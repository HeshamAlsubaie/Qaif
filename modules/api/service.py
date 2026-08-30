"""Service layer: the DB-touching orchestration behind the routes (reads + the single write).

Reads reuse the report module's :class:`CaseReader` (SELECT-only assembly) and run the Layer-4
timeline read-only, so the API and the report can never disagree about the case. The one write —
:func:`review_suggestion` — records a human's R6 decision: it updates ONLY the suggestion's review
status (who/when) and writes ONE R10 audit row, touching nothing else. Everything here raises the
API's typed errors, which the app maps to clean HTTP status codes.
"""

from __future__ import annotations

import hashlib
import json
import logging
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from typing import Any, TypeVar

from sqlalchemy import ColumnElement, Select, or_, select
from sqlalchemy.orm import InstrumentedAttribute, Session

from core.audit.log import record_audit
from core.cases.models import Case
from core.contracts import tier_for_confidence
from core.contracts.common import zone_provenance
from core.db.models import (
    AiSuggestion,
    Entity,
    Evidence,
    Finding,
    ProbabilisticFinding,
    Relationship,
)
from core.evidence.custody import append_custody_entry
from core.evidence.models import ChainOfCustody, CustodyAction
from modules.agent import AgentConfig, LLMError, build_provider
from modules.analysis.crypto.errors import DataSourceError
from modules.correlation.timeline import (
    CorrelationTimelineModule,
    PostgresTimelineSource,
    TimelineConfig,
    TimelineResult,
)
from modules.lookup.detect import detect
from modules.lookup.result import STATUS_OK
from modules.report import (
    CaseData,
    CaseReader,
    ReportArtifacts,
    ReportCaseModule,
    default_meta,
)
from modules.report.errors import CaseNotFoundError as ReportCaseNotFoundError

from .correlations import CorrelationSource, CorrelationView
from .errors import CaseNotFoundError, PromoteError, SuggestionNotFoundError
from .serialize import correlation_report_items, timeline_report_items

# The audit action recorded for every review decision (R10). Stable regardless of the decision;
# the decision itself is captured in the suggestion status and the audit details.
_REVIEW_ACTION = "ai_suggestion.review"

# Decision (request vocabulary) → suggestion status (the DB's CHECK vocabulary: accepted|rejected).
_DECISION_STATUS = {"approved": "accepted", "rejected": "rejected"}


def _audit_actor(identity: str, role: str) -> str:
    """The R10 audit actor: the identity annotated with the access role that authorized the write,
    e.g. ``"analyst.hesham (Investigator)"``. The role is part of write attribution — who acted AND
    under what authority — while the identity alone stays the entity/custody field (a person, not a
    role). Only Investigator writes reach this (a Viewer is refused before any audit)."""
    return f"{identity} ({role})"


# A Select of any row shape — lets ``_scope`` add a case filter while preserving the exact
# statement type it was handed (so each group's row type survives to ``session.scalars``).
_SelectT = TypeVar("_SelectT", bound="Select[Any]")


def _ensure_case(session: Session, case_id: int) -> Case:
    case = session.get(Case, case_id)
    if case is None:
        raise CaseNotFoundError(f"case {case_id} does not exist")
    return case


def read_case_data(session: Session, case_id: int) -> CaseData:
    """Assemble the case via the SELECT-only :class:`CaseReader` (maps its not-found to ours)."""
    try:
        return CaseReader(session).read_case(case_id)
    except ReportCaseNotFoundError as exc:
        raise CaseNotFoundError(str(exc)) from exc


def read_timeline(session: Session, case_id: int) -> TimelineResult:
    """Reconcile the case's events read-only (raises if the case does not exist)."""
    _ensure_case(session, case_id)
    source = PostgresTimelineSource(session, TimelineConfig())
    return CorrelationTimelineModule(source, TimelineConfig()).reconcile_case(case_id)


def read_correlations(
    session: Session, case_id: int, source: CorrelationSource
) -> tuple[CorrelationView, ...]:
    """Read the case's 4.3 correlations from the injected source (raises if the case is unknown)."""
    _ensure_case(session, case_id)
    return source.read(case_id)


def _build_report_artifacts(
    session: Session,
    case_id: int,
    *,
    correlation_source: CorrelationSource,
    generated_at: datetime,
) -> ReportArtifacts:
    """Build both report artifacts (JSON + derived PDF) read-only over the case + Layer-4 outputs.

    Read-only: the report module reads via ``CaseReader`` and recomputes no analysis; the timeline
    is reconciled read-only and the correlations come from the injected (read-only) source.
    """
    _ensure_case(session, case_id)
    timeline_result = read_timeline(session, case_id)
    events, ambiguities, summary = timeline_report_items(timeline_result)
    correlations = correlation_report_items(correlation_source.read(case_id))
    module = ReportCaseModule.from_session(session)
    return module.generate(
        case_id,
        default_meta(generated_at),
        timeline_events=events,
        timeline_ambiguities=ambiguities,
        timeline_summary=summary,
        correlations=correlations,
    )


def read_report(
    session: Session,
    case_id: int,
    *,
    correlation_source: CorrelationSource,
    generated_at: datetime,
) -> dict[str, Any]:
    """Render the canonical 6.1 report (JSON) over the case + its Layer-4 timeline/correlations."""
    return _build_report_artifacts(
        session, case_id, correlation_source=correlation_source, generated_at=generated_at
    ).report


def read_report_pdf(
    session: Session,
    case_id: int,
    *,
    correlation_source: CorrelationSource,
    generated_at: datetime,
) -> ReportArtifacts:
    """Render the report as a PDF exhibit (with its JSON + integrity hash), read-only.

    Returns the full :class:`ReportArtifacts` so the route can serve ``pdf_bytes`` and stamp the
    delivered-file SHA-256 header + the ``QAIF-{case_number}_report_{UTC}.pdf`` filename.
    """
    return _build_report_artifacts(
        session, case_id, correlation_source=correlation_source, generated_at=generated_at
    )


# -- shadow assistant (READ-ONLY case-scoped chat) --------------------------

_LOGGER = logging.getLogger(__name__)

_ASSISTANT_SYSTEM = (
    "You are the QAIF Shadow Assistant: a READ-ONLY, advisory analyst for ONE forensic case. You "
    "help the investigator reason about the case. You decide nothing, you approve nothing, and you "
    "write nothing to the case — you are outside custody and the audit trail. "
    "R4 DISCIPLINE (mandatory): keep grounded fact separate from inference. When the case data "
    "below supports a statement, say 'the case shows ...' and cite the evidence id(s). When you go "
    "beyond the data, say 'I'm inferring ...' or 'hypothesis: ...' and NEVER present an inference "
    "as a confirmed fact. CONFIRMED findings are grounded; PROBABILISTIC findings are leads, not "
    "fact. If the case data does not answer the question, say so plainly rather than inventing. "
    "Be concise."
)

_ASSISTANT_DISCLAIMER = (
    "Advisory only — a read-only working session. Not case evidence, not recorded to the case, "
    "never audited. Grounded claims cite the case; anything else is the assistant's inference."
)


@dataclass(frozen=True)
class AssistantAnswer:
    """One assistant turn: the answer plus which model produced it (or an honest unavailable)."""

    status: str
    answer: str
    provider: str | None
    model: str | None
    grounded: bool
    disclaimer: str = _ASSISTANT_DISCLAIMER


def _assistant_context(data: CaseData) -> str:
    """A compact STRUCTURAL summary of the case for grounding (no raw evidence bytes egress; R9)."""
    c = data.case
    lines = [
        f"CASE {c.case_number}: {c.title}",
        f"Classification: {c.classification}   Status: {c.status}",
        f"Opened: {c.opened_at.astimezone(UTC).isoformat()} by {c.opened_by}",
        f"Evidence items: {len(data.evidence)}",
    ]
    if data.confirmed_findings:
        lines.append("CONFIRMED findings (grounded case facts):")
        lines += [
            f"  - [{f.severity}] {f.title}  cites evidence {list(f.cited_evidence_ids)}"
            for f in data.confirmed_findings
        ]
    if data.probabilistic_findings:
        lines.append("PROBABILISTIC findings (leads, NOT confirmed):")
        lines += [
            f"  - [{f.severity}] {f.title}  confidence={f.confidence}"
            for f in data.probabilistic_findings
        ]
    if data.entities:
        lines.append("Entities:")
        lines += [f"  - {e.entity_type} '{e.value}' ({e.tier})" for e in list(data.entities)[:60]]
    if data.timeline_summary:
        lines.append(f"Timeline: {data.timeline_summary}")
    return "\n".join(lines)


def _parse_history(history: str | None) -> list[tuple[str, str]]:
    """Parse the client's ephemeral chat history (JSON string) defensively; cap to recent turns."""
    if not history:
        return []
    try:
        raw = json.loads(history)
    except (ValueError, TypeError):
        return []
    turns: list[tuple[str, str]] = []
    if isinstance(raw, list):
        for item in raw[-8:]:
            if isinstance(item, dict):
                content = str(item.get("content", "")).strip()
                if content:
                    turns.append((str(item.get("role", "user")), content))
    return turns


def answer_assistant(
    session: Session,
    case_id: int,
    *,
    question: str,
    history: str | None,
) -> AssistantAnswer:
    """Answer ONE case question, READ-ONLY: read the case, call the wired LLM, return its answer.

    Reads case data via the SELECT-only ``CaseReader`` (unknown case → 404 upstream) and calls the
    configured model as an EXTERNAL READ. It writes nothing and is never audited. OPSEC (R9): the
    grounding is a STRUCTURAL summary (no raw evidence), and ``AGENT_LOCAL_ONLY`` forces the
    on-machine provider (``build_provider`` refuses cloud when local-only). A model that is not
    configured/reachable degrades to a clean ``unavailable`` — never a 500, never a fabricated fact.
    """
    data = read_case_data(session, case_id)
    if not question.strip():
        return AssistantAnswer(
            "ok",
            "Ask a question about this case and I'll help you reason about it.",
            None,
            None,
            True,
        )
    # json_mode off: a chat wants prose, not a structured suggestion object.
    config = replace(AgentConfig.from_env(), json_mode=False)
    try:
        provider = build_provider(config)
        convo = "\n".join(f"{role.upper()}: {content}" for role, content in _parse_history(history))
        user = (
            f"CASE DATA (read-only grounding):\n{_assistant_context(data)}\n\n"
            + (f"CONVERSATION SO FAR:\n{convo}\n\n" if convo else "")
            + f"INVESTIGATOR QUESTION: {question.strip()}"
        )
        answer = provider.generate(_ASSISTANT_SYSTEM, user).strip()
        return AssistantAnswer(
            "ok",
            answer or "(the model returned an empty answer)",
            provider.provider_name,
            provider.model_name,
            True,
        )
    except (LLMError, DataSourceError) as exc:
        _LOGGER.info("shadow assistant unavailable for case %s: %s", case_id, exc)
        return AssistantAnswer(
            "unavailable",
            "The shadow assistant is not available right now: the language model is not "
            "configured or could not be reached. Your case reads are unaffected.",
            config.provider,
            None,
            True,
        )


# -- case search (cross-case, SELECT-only) ----------------------------------


@dataclass(frozen=True)
class CaseHit:
    case_id: int
    case_number: str
    title: str
    classification: str
    status: str
    opened_at: datetime
    closed_at: datetime | None


@dataclass(frozen=True)
class EvidenceHit:
    case_id: int
    evidence_id: int
    original_filename: str
    evidence_type: str
    sha256: str
    source_description: str | None
    acquired_at: datetime
    acquired_at_original_tz: str


@dataclass(frozen=True)
class EntityHit:
    case_id: int
    entity_id: int
    entity_type: str
    value: str
    normalized_value: str
    tier: str
    confidence: float | None
    first_seen: datetime
    first_seen_original_tz: str
    last_seen: datetime
    last_seen_original_tz: str


@dataclass(frozen=True)
class FindingHit:
    case_id: int
    finding_id: int
    module_id: str
    severity: str
    title: str
    description: str
    tier: str
    confidence: float | None
    method_description: str | None
    limitations: str | None
    observed_at: datetime
    observed_at_original_tz: str


@dataclass(frozen=True)
class SearchResult:
    """Grouped, database-free search hits. Confirmed and probabilistic findings are kept in
    SEPARATE tuples (R4); ``truncated`` marks any group that hit the per-group ``limit``."""

    query: str
    case_id: int | None
    cases: tuple[CaseHit, ...]
    evidence: tuple[EvidenceHit, ...]
    entities: tuple[EntityHit, ...]
    findings_confirmed: tuple[FindingHit, ...]
    findings_probabilistic: tuple[FindingHit, ...]
    truncated: dict[str, bool]


def _escape_like(term: str) -> str:
    """Escape LIKE/ILIKE metacharacters so a term is matched LITERALLY.

    Without this, a user searching for ``%`` or ``_`` would match every row (``%`` is
    ILIKE's wildcard). Backslash is escaped first (it is the escape char), then ``%`` and ``_``.
    Used with ``.ilike(pattern, escape="\\")`` so the escaping is honoured by Postgres.
    """
    return term.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def _ilike_any(
    columns: list[InstrumentedAttribute[str] | InstrumentedAttribute[str | None]], pattern: str
) -> ColumnElement[bool]:
    """An OR of case-insensitive LITERAL substring matches across *columns*."""
    return or_(*(column.ilike(pattern, escape="\\") for column in columns))


def search_cases(
    session: Session, query: str, *, limit: int, case_id: int | None = None
) -> SearchResult:
    """Cross-case, SELECT-only substring search over case data (R5: reads nothing else).

    Matching is case-insensitive LITERAL substring (``ILIKE '%term%'`` with metacharacters
    escaped, so a literal ``%`` never matches everything). Optional ``case_id`` narrows to one
    case. Confirmed and probabilistic findings are read from their SEPARATE tables and returned in
    SEPARATE groups (R4). ``ai_suggestions`` are intentionally not searched — AI output stays in
    its own R6 resource. Each group fetches ``limit + 1`` rows to flag truncation without a second
    COUNT query. This performs no write and records no audit row: a read is not a state change
    (R10).
    """
    pattern = f"%{_escape_like(query)}%"

    def _scope(stmt: _SelectT, model_case_id: InstrumentedAttribute[int]) -> _SelectT:
        return stmt if case_id is None else stmt.where(model_case_id == case_id)

    truncated: dict[str, bool] = {}

    def _take(rows: list[Any], group: str) -> list[Any]:
        truncated[group] = len(rows) > limit
        return rows[:limit]

    case_stmt = _scope(
        select(Case)
        .where(_ilike_any([Case.case_number, Case.title, Case.classification], pattern))
        .order_by(Case.opened_at.desc(), Case.id.desc())
        .limit(limit + 1),
        Case.id,  # a case's OWN id is the case scope
    )
    case_rows = _take(list(session.scalars(case_stmt).all()), "cases")
    cases = tuple(
        CaseHit(
            case_id=r.id,
            case_number=r.case_number,
            title=r.title,
            classification=r.classification,
            status=r.status,
            opened_at=r.opened_at,
            closed_at=r.closed_at,
        )
        for r in case_rows
    )

    ev_stmt = _scope(
        select(Evidence)
        .where(
            _ilike_any(
                [
                    Evidence.original_filename,
                    Evidence.sha256,
                    Evidence.evidence_type,
                    Evidence.source_description,
                ],
                pattern,
            )
        )
        .order_by(Evidence.acquired_at.desc(), Evidence.id.desc())
        .limit(limit + 1),
        Evidence.case_id,
    )
    ev_rows = _take(list(session.scalars(ev_stmt).all()), "evidence")
    evidence = tuple(
        EvidenceHit(
            case_id=r.case_id,
            evidence_id=r.id,
            original_filename=r.original_filename,
            evidence_type=r.evidence_type,
            sha256=r.sha256,
            source_description=r.source_description,
            acquired_at=r.acquired_at,
            acquired_at_original_tz=r.acquired_at_original_tz,
        )
        for r in ev_rows
    )

    ent_stmt = _scope(
        select(Entity)
        .where(_ilike_any([Entity.value, Entity.normalized_value, Entity.entity_type], pattern))
        .order_by(Entity.last_seen.desc(), Entity.id.desc())
        .limit(limit + 1),
        Entity.case_id,
    )
    ent_rows = _take(list(session.scalars(ent_stmt).all()), "entities")
    entities = tuple(
        EntityHit(
            case_id=r.case_id,
            entity_id=r.id,
            entity_type=r.entity_type,
            value=r.value,
            normalized_value=r.normalized_value,
            tier=tier_for_confidence(r.confidence),  # R4: the ONE shared rule
            confidence=r.confidence,
            first_seen=r.first_seen,
            first_seen_original_tz=r.first_seen_original_tz,
            last_seen=r.last_seen,
            last_seen_original_tz=r.last_seen_original_tz,
        )
        for r in ent_rows
    )

    conf_stmt = _scope(
        select(Finding)
        .where(_ilike_any([Finding.title, Finding.description], pattern))
        .order_by(Finding.observed_at.desc(), Finding.id.desc())
        .limit(limit + 1),
        Finding.case_id,
    )
    conf_rows = _take(list(session.scalars(conf_stmt).all()), "findings_confirmed")
    findings_confirmed = tuple(
        FindingHit(
            case_id=r.case_id,
            finding_id=r.id,
            module_id=r.module_id,
            severity=r.severity,
            title=r.title,
            description=r.description,
            # A confirmed-table row is confirmed by construction; derived via the same R4 rule.
            tier=tier_for_confidence(None),
            confidence=None,
            method_description=None,
            limitations=None,
            observed_at=r.observed_at,
            observed_at_original_tz=r.observed_at_original_tz,
        )
        for r in conf_rows
    )

    prob_stmt = _scope(
        select(ProbabilisticFinding)
        .where(
            _ilike_any(
                [
                    ProbabilisticFinding.title,
                    ProbabilisticFinding.description,
                    ProbabilisticFinding.method_description,
                    ProbabilisticFinding.limitations,
                ],
                pattern,
            )
        )
        .order_by(ProbabilisticFinding.observed_at.desc(), ProbabilisticFinding.id.desc())
        .limit(limit + 1),
        ProbabilisticFinding.case_id,
    )
    prob_rows = _take(list(session.scalars(prob_stmt).all()), "findings_probabilistic")
    findings_probabilistic = tuple(
        FindingHit(
            case_id=r.case_id,
            finding_id=r.id,
            module_id=r.module_id,
            severity=r.severity,
            title=r.title,
            description=r.description,
            tier=tier_for_confidence(r.confidence),  # non-null ⇒ probabilistic, same R4 rule
            confidence=r.confidence,
            method_description=r.method_description,
            limitations=r.limitations,
            observed_at=r.observed_at,
            observed_at_original_tz=r.observed_at_original_tz,
        )
        for r in prob_rows
    )

    return SearchResult(
        query=query,
        case_id=case_id,
        cases=cases,
        evidence=evidence,
        entities=entities,
        findings_confirmed=findings_confirmed,
        findings_probabilistic=findings_probabilistic,
        truncated=truncated,
    )


# -- cross-case EXACT match (SELECT-only) ------------------------------------


@dataclass(frozen=True)
class MatchHit:
    """One entity whose normalized_value EXACTLY equals the normalized indicator, with case context.
    ``tier`` is the entity's R4 tier, so a caller can say 'appears in case X as a CONFIRMED hash'.
    """

    case_id: int
    case_title: str
    entity_id: int
    entity_type: str
    matched_value: str
    normalized_value: str
    tier: str


@dataclass(frozen=True)
class MatchResult:
    """The cross-case exact-match answer: the normalized key, the detected type, and the hits."""

    indicator: str
    normalized: str
    detected_type: str | None
    matches: tuple[MatchHit, ...]


def _normalize_indicator(indicator: str) -> tuple[str, str | None]:
    """Normalize *indicator* to the entity-store match key, plus its detected type (or ``None``).

    Reuses :func:`modules.lookup.detect.detect` so casing/format variants collapse to the SAME form
    the entity store normalizes to on ingest (domain/hash/ETH lower-cased, CVE upper-cased, …). This
    is what makes the exact compare correct: ``"EVIL.EXAMPLE"`` and ``"evil.example"`` share a key,
    while ``"evil.example.com"`` stays a DIFFERENT key (so it can never false-positive against
    ``"evil.example"``). An UNRECOGNIZED form gets a best-effort trim+lower key — never a crash.
    """
    detected = detect(indicator)
    if detected.recognized:
        return detected.value, detected.type.value
    return indicator.strip().lower(), None


def match_indicator(session: Session, indicator: str) -> MatchResult:
    """Cross-case EXACT match: every case entity whose ``normalized_value`` EQUALS the normalized
    indicator (R5 SELECT-only). 'Have we seen this before?' — the foundation of the search-first UX.

    EXACT normalized-value equality (``=``), NEVER substring/ILIKE, so there are NO false positives
    BY CONSTRUCTION: ``"evil.example"`` cannot match a stored ``"evil.example.com"`` (different
    values entirely). Equality needs no metacharacter escaping. Each match carries the entity's tier
    (R4) and its case context. Writes NOTHING and records NO audit — a read is not a state change
    (R10). An unrecognized/absent indicator simply matches nothing (``matches`` empty), never a 500.
    """
    normalized, detected_type = _normalize_indicator(indicator)
    stmt = (
        select(Entity)
        .where(Entity.normalized_value == normalized)  # EXACT — no substring, no false positives
        .order_by(Entity.case_id, Entity.id)
    )
    entities = list(session.scalars(stmt).all())

    # Resolve each matching entity's case title once (SELECT-only ``get``; the fake test session and
    # real Postgres both answer it), so a caller can name the case an indicator appears in.
    titles: dict[int, str] = {}
    matches: list[MatchHit] = []
    for e in entities:
        if e.case_id not in titles:
            case = session.get(Case, e.case_id)
            titles[e.case_id] = case.title if case is not None else ""
        matches.append(
            MatchHit(
                case_id=e.case_id,
                case_title=titles[e.case_id],
                entity_id=e.id,
                entity_type=e.entity_type,
                matched_value=e.value,
                normalized_value=e.normalized_value,
                tier=tier_for_confidence(e.confidence),  # R4: the ONE shared rule
            )
        )

    return MatchResult(
        indicator=indicator,
        normalized=normalized,
        detected_type=detected_type,
        matches=tuple(matches),
    )


# -- promote-to-case: the SECOND audited write ------------------------------

_PROMOTE_MODULE = "lookup.ioc"
_PROMOTE_AUDIT_ACTION = "case.promote_ioc"
_INTEL_SNAPSHOT_TYPE = "intel-snapshot"
_TZ_UTC = "UTC"
# A promoted indicator/finding is a LEAD, not proven — a non-null confidence ⇒ probabilistic (R4).
_PROMOTED_LEAD_CONFIDENCE = 0.5

# detect.py indicator type → canonical entity type (CLAUDE.md §5). A type absent here has no
# canonical entity type, so its indicator cannot be ingested as an entity — promotion is rejected
# (PromoteError → 400) rather than inventing a local entity type.
_ENTITY_TYPE_FOR_DETECTED: dict[str, str] = {
    "file_hash": "FileHash",
    "ip": "IP",
    "domain": "Domain",
    "url": "URL",
    "eth_address": "Wallet",
    "btc_address": "Wallet",
    "eth_tx": "Transaction",
    "btc_tx": "Transaction",
}


@dataclass(frozen=True)
class PromoteOutcome:
    """The result of a promotion: the case it landed in + the sealed evidence/custody it started."""

    case_id: int
    created: bool
    entity_id: int
    evidence_id: int
    sha256: str
    finding_count: int
    custody_started: bool


def _canonical_snapshot(lookup_results: list[dict[str, Any]]) -> bytes:
    """Canonical JSON of the source results (sorted keys, no whitespace) — the EXACT bytes we
    SHA-256 to seal 'exactly what the sources claimed, unaltered since promotion' (R2)."""
    return json.dumps(
        lookup_results, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str
    ).encode("utf-8")


@dataclass(frozen=True)
class _SealOutcome:
    """The result of sealing a snapshot into a case (shared by promote and add-to-case).

    Carries what BOTH callers need to build their response/audit: the probabilistic entity, the
    intel-snapshot evidence + its SHA-256, the count/ids of the findings, and the ACQUIRED custody
    entry (id + hashes) so a caller can echo the genesis-of-collection event."""

    entity_id: int
    evidence_id: int
    sha256: str
    detected_type: str | None
    sources: tuple[str, ...]
    finding_count: int
    finding_ids: tuple[int, ...]
    custody_entry_id: int
    custody_action: str
    custody_actor: str
    custody_recorded_at: datetime
    custody_prev_hash: str
    custody_entry_hash: str


def _seal_snapshot_into_case(
    session: Session,
    *,
    case_id: int,
    indicator: str,
    detected_type: str | None,
    lookup_results: list[dict[str, Any]],
    lookup_performed_at: datetime,
    actor: str,
    now: datetime,
) -> _SealOutcome:
    """Seal ``lookup_results`` into an ALREADY-EXISTING case as ONE intel-snapshot — the shared,
    already-verified sealing machinery that BOTH promote-to-case and add-to-case reuse (never
    duplicated). The caller resolves/creates the case and owns the transaction (this does NOT
    commit) and writes its OWN R10 audit (so promote and add-to-case stay distinct forensic acts).

    All in the caller's transaction: (1) the indicator as a PROBABILISTIC Entity — a lead, not
    confirmed (R4) — get-or-created by (case, normalized_value) so a re-seal is idempotent; (2) an
    ``intel-snapshot`` Evidence whose SHA-256 seals the canonical source-result snapshot (R2),
    honestly typed as a claim record (not a seized artifact), idempotent by (case, sha256), with ONE
    ACQUIRED custody entry (R3, via :func:`append_custody_entry` — never a direct ChainOfCustody
    write); (3) a PROBABILISTIC finding per meaningful (``ok``) source hit, each CITING the snapshot
    (R4 — external claims, never confirmed). Raises :class:`PromoteError` (→ 400) if the indicator
    has no canonical entity type.
    """
    normalized, redetected = _normalize_indicator(indicator)
    effective_type = detected_type or redetected
    entity_type = _ENTITY_TYPE_FOR_DETECTED.get(effective_type or "")
    if entity_type is None:
        raise PromoteError(
            f"cannot seal an indicator of type {effective_type!r}: it has no canonical entity "
            "type (supported: file-hash / ip / domain / url / wallet / transaction indicators)"
        )
    performed_at = (
        lookup_performed_at
        if lookup_performed_at.tzinfo is not None
        else lookup_performed_at.replace(tzinfo=UTC)
    )

    content = _canonical_snapshot(lookup_results)
    sha256 = hashlib.sha256(content).hexdigest()
    sources = tuple(sorted({str(r.get("source")) for r in lookup_results if r.get("source")}))

    # 1. INDICATOR ENTITY — a probabilistic LEAD (R4). Idempotent by (case, normalized_value).
    entity = session.scalar(
        select(Entity).where(Entity.case_id == case_id, Entity.normalized_value == normalized)
    )
    if entity is None:
        entity = Entity(
            case_id=case_id,
            entity_type=entity_type,
            value=indicator.strip(),
            normalized_value=normalized,
            first_seen=now,
            first_seen_original_tz=_TZ_UTC,
            last_seen=now,
            last_seen_original_tz=_TZ_UTC,
            source_module=_PROMOTE_MODULE,
            attributes={"promoted_from_lookup": True, "detected_type": effective_type},
            confidence=_PROMOTED_LEAD_CONFIDENCE,  # non-null ⇒ probabilistic (R4)
        )
        session.add(entity)
        session.flush()

    # 2. INTEL-SNAPSHOT EVIDENCE — sealed by SHA-256 (R2), custody STARTS with ACQUIRED (R3).
    # Idempotent by (case, sha256): a re-seal finds the same snapshot and never re-seals custody.
    evidence = session.scalar(
        select(Evidence).where(Evidence.case_id == case_id, Evidence.sha256 == sha256)
    )
    if evidence is None:
        evidence = Evidence(
            case_id=case_id,
            original_filename=f"ioc-lookup-{sha256[:12]}.intel.json",
            evidence_type=_INTEL_SNAPSHOT_TYPE,  # a claim record, NOT a seized artifact — honest
            sha256=sha256,
            size_bytes=len(content),
            storage_uri=f"intel-snapshot://{sha256}",
            storage_version_id=f"ver-{sha256[:8]}",
            acquired_at=now,
            acquired_at_original_tz=_TZ_UTC,
            acquired_by=actor,
            source_description=(
                f"QAIF IOC lookup snapshot for {indicator} — external source claims "
                f"({', '.join(sources) or 'none'}) retrieved {performed_at.isoformat()}"
            ),
        )
        session.add(evidence)
        session.flush()
        # ONE clean ACQUIRED origin — QAIF captured claims, it did not analyze (no ANALYZED here).
        custody = append_custody_entry(
            session,
            evidence_id=evidence.id,
            case_id=case_id,
            action=CustodyAction.ACQUIRED,
            actor=actor,
            recorded_at=now,
        )
    else:
        # Idempotent re-seal: reuse the existing snapshot's ACQUIRED origin (never a second custody
        # event for the same sealed bytes — this keeps "adding" to one custody event per snapshot).
        existing_origin = session.scalar(
            select(ChainOfCustody)
            .where(
                ChainOfCustody.evidence_id == evidence.id,
                ChainOfCustody.action == CustodyAction.ACQUIRED.value,
            )
            .order_by(ChainOfCustody.id.asc())
            .limit(1)
        )
        if existing_origin is None:  # defensive: an intel-snapshot must never lack its origin (R3)
            existing_origin = append_custody_entry(
                session,
                evidence_id=evidence.id,
                case_id=case_id,
                action=CustodyAction.ACQUIRED,
                actor=actor,
                recorded_at=now,
            )
        custody = existing_origin

    # 3. FINDINGS — a PROBABILISTIC finding per meaningful hit, each CITING the snapshot (R4).
    finding_count = 0
    finding_ids: list[int] = []
    for result in lookup_results:
        if result.get("status") != STATUS_OK:
            continue  # only sources that actually HAD data become a lead finding
        source = str(result.get("source") or "source")
        family = str(result.get("family") or "external")
        title = f"[IOC lookup] {source} reports data on {indicator}"
        finding_count += 1
        finding = session.scalar(
            select(ProbabilisticFinding).where(
                ProbabilisticFinding.case_id == case_id, ProbabilisticFinding.title == title
            )
        )
        if finding is None:
            finding = ProbabilisticFinding(
                case_id=case_id,
                evidence_id=evidence.id,
                module_id=_PROMOTE_MODULE,
                severity="medium",
                title=title,
                description=(
                    f"{source} ({family}) returned a result for {indicator} in an IOC lookup "
                    f"retrieved {performed_at.isoformat()}. External-source claim reported "
                    f"verbatim — a lead, not confirmed QAIF evidence."
                ),
                observed_at=performed_at,
                observed_at_original_tz=zone_provenance(performed_at),
                confidence=_PROMOTED_LEAD_CONFIDENCE,
                method_description=f"IOC lookup fan-out to external source {source}",
                limitations="external-source claim; not confirmed by QAIF; a lead pending analysis",
            )
            session.add(finding)
            session.flush()
        finding_ids.append(finding.id)

    return _SealOutcome(
        entity_id=entity.id,
        evidence_id=evidence.id,
        sha256=sha256,
        detected_type=effective_type,
        sources=sources,
        finding_count=finding_count,
        finding_ids=tuple(finding_ids),
        custody_entry_id=custody.id,
        custody_action=custody.action,
        custody_actor=custody.actor,
        custody_recorded_at=custody.recorded_at,
        custody_prev_hash=custody.prev_hash,
        custody_entry_hash=custody.entry_hash,
    )


def promote_ioc(
    session: Session,
    *,
    indicator: str,
    detected_type: str | None,
    lookup_results: list[dict[str, Any]],
    lookup_performed_at: datetime,
    mode: str,
    new_title: str | None,
    existing_case_id: int | None,
    promoter: str,
    role: str,
    now: datetime,
) -> PromoteOutcome:
    """Promote an IOC lookup into a case — the SECOND audited write (R10). ATOMIC: ONE transaction,
    committed only if EVERY step succeeds; ANY failure rolls the whole thing back (no half-created
    case, orphan evidence, or partial custody). Custody BEGINS here — casual lookups carry none.

    (1) Resolves the case (new, or an existing one that must exist → 404); (2) seals the WHOLE
    lookup-result snapshot into it via the shared :func:`_seal_snapshot_into_case` (probabilistic
    entity + intel-snapshot evidence + ONE ACQUIRED custody + a finding per ``ok`` source, all R4);
    (3) writes an R10 audit row with full promote provenance. Commits last. The sealing machinery is
    SHARED with add-to-case; only case-resolution and the audit action/details are promote's own.
    """
    performed_at = (
        lookup_performed_at
        if lookup_performed_at.tzinfo is not None
        else lookup_performed_at.replace(tzinfo=UTC)
    )
    # Precompute the snapshot seal for the NEW-case human key (unique, R2). The shared sealer
    # recomputes the same deterministic hash when it seals — identical bytes, identical digest.
    sha256 = hashlib.sha256(_canonical_snapshot(lookup_results)).hexdigest()

    # 1. CASE — load the existing one (404 if absent) or open a new one.
    if mode == "existing":
        assert existing_case_id is not None
        case = session.get(Case, existing_case_id)
        if case is None:
            raise CaseNotFoundError(f"case {existing_case_id} does not exist")
        created = False
    else:
        assert new_title is not None
        case = Case(
            # Microsecond timestamp + a snapshot-hash fragment keeps the human key unique (R2 seal).
            case_number=f"IOC-{now.strftime('%Y%m%dT%H%M%S%f')}-{sha256[:6]}",
            title=new_title,
            classification="restricted",
            opened_at=now,
            opened_by=promoter,
        )
        session.add(case)
        session.flush()
        created = True
    case_id = case.id

    # 2. SEAL — the shared machinery (entity + intel-snapshot + ACQUIRED custody + findings).
    seal = _seal_snapshot_into_case(
        session,
        case_id=case_id,
        indicator=indicator,
        detected_type=detected_type,
        lookup_results=lookup_results,
        lookup_performed_at=lookup_performed_at,
        actor=promoter,
        now=now,
    )

    # 3. AUDIT (R10) — full provenance: searched → sources claimed → operator opened case → sealed.
    # The actor carries the access role that authorized this write (promoter is the pure identity on
    # opened_by/custody; the audit records identity + role).
    record_audit(
        session,
        actor=_audit_actor(promoter, role),
        action=_PROMOTE_AUDIT_ACTION,
        target=f"case:{case_id}",
        case_id=case_id,
        occurred_at=now,
        details=(
            f"indicator={indicator}; detected_type={seal.detected_type}; "
            f"target={'existing' if mode == 'existing' else 'new'} case_id={case_id}; "
            f"sources=[{', '.join(seal.sources)}]; lookup_performed_at={performed_at.isoformat()}; "
            f"promoted_at={now.isoformat()}; entity_id={seal.entity_id}; "
            f"evidence_id={seal.evidence_id}; sha256={seal.sha256}"
        ),
    )

    session.commit()
    return PromoteOutcome(
        case_id=case_id,
        created=created,
        entity_id=seal.entity_id,
        evidence_id=seal.evidence_id,
        sha256=seal.sha256,
        finding_count=seal.finding_count,
        custody_started=True,
    )


# -- add to case: the FOURTH audited write ----------------------------------

_ADD_EVIDENCE_AUDIT_ACTION = "case.add_evidence"


@dataclass(frozen=True)
class AddToCaseOutcome:
    """The result of adding ONE finding to an existing case: the sealed intel-snapshot + its
    ACQUIRED custody event, the probabilistic entity, and the finding(s) created/reused."""

    case_id: int
    evidence_id: int
    entity_id: int
    sha256: str
    finding_ids: tuple[int, ...]
    custody_entry_id: int
    custody_action: str
    custody_actor: str
    custody_recorded_at: datetime
    custody_prev_hash: str
    custody_entry_hash: str


def add_finding_to_case(
    session: Session,
    *,
    case_id: int,
    indicator: str,
    detected_type: str | None,
    lookup_result: dict[str, Any],
    lookup_performed_at: datetime,
    actor: str,
    role: str,
    now: datetime,
) -> AddToCaseOutcome:
    """Add ONE finding to an EXISTING opened case — the FOURTH audited write (R10). "Looking !=
    collecting; adding = collecting": each add is exactly ONE ACQUIRED custody event sealing that
    single finding as intel-snapshot evidence UNDER the case's chain. ATOMIC: ONE transaction, all
    steps commit or ANY failure rolls back (no orphan evidence/custody).

    DISTINCT from promote (out-of-case → creates/seeds a case): this collects INTO a case already
    opened — so the case MUST exist (404 if not). Reuses the SHARED :func:`_seal_snapshot_into_case`
    for the sealing (probabilistic entity + intel-snapshot + ONE ACQUIRED custody + probabilistic
    finding, R4 — a claim record, never confirmed), then writes its OWN R10 audit under a distinct
    ``case.add_evidence`` action. Idempotent by (case, sha256): re-adding an identical finding
    reuses the snapshot and never double-seals custody.
    """
    case = session.get(Case, case_id)
    if case is None:
        raise CaseNotFoundError(f"case {case_id} does not exist")

    performed_at = (
        lookup_performed_at
        if lookup_performed_at.tzinfo is not None
        else lookup_performed_at.replace(tzinfo=UTC)
    )

    # ONE finding = ONE snapshot = ONE ACQUIRED custody event (the single-result list is the seal).
    seal = _seal_snapshot_into_case(
        session,
        case_id=case_id,
        indicator=indicator,
        detected_type=detected_type,
        lookup_results=[lookup_result],
        lookup_performed_at=lookup_performed_at,
        actor=actor,
        now=now,
    )

    # R10 audit — a DISTINCT act from promote: in-case evidence collection (case.add_evidence).
    record_audit(
        session,
        actor=_audit_actor(actor, role),
        action=_ADD_EVIDENCE_AUDIT_ACTION,
        target=f"case:{case_id}",
        case_id=case_id,
        occurred_at=now,
        details=(
            f"indicator={indicator}; detected_type={seal.detected_type}; case_id={case_id}; "
            f"sources=[{', '.join(seal.sources)}]; lookup_performed_at={performed_at.isoformat()}; "
            f"added_at={now.isoformat()}; entity_id={seal.entity_id}; "
            f"evidence_id={seal.evidence_id}; sha256={seal.sha256}"
        ),
    )

    session.commit()
    return AddToCaseOutcome(
        case_id=case_id,
        evidence_id=seal.evidence_id,
        entity_id=seal.entity_id,
        sha256=seal.sha256,
        finding_ids=seal.finding_ids,
        custody_entry_id=seal.custody_entry_id,
        custody_action=seal.custody_action,
        custody_actor=seal.custody_actor,
        custody_recorded_at=seal.custody_recorded_at,
        custody_prev_hash=seal.custody_prev_hash,
        custody_entry_hash=seal.custody_entry_hash,
    )


# -- open a case: the THIRD audited write -----------------------------------

_OPEN_CASE_AUDIT_ACTION = "case.open"


@dataclass(frozen=True)
class OpenCaseOutcome:
    """The result of opening an empty case: the container + its genesis custody entry."""

    case_id: int
    title: str
    opened_by: str
    opened_at: datetime
    reason: str
    custody_entry_id: int
    custody_action: str
    custody_actor: str
    custody_recorded_at: datetime
    custody_details: str | None
    custody_prev_hash: str
    custody_entry_hash: str


def open_case(
    session: Session,
    *,
    title: str,
    reason: str,
    opener: str,
    role: str,
    now: datetime,
) -> OpenCaseOutcome:
    """Open an EMPTY, attributed case container — the THIRD audited write (R10). ATOMIC: ONE
    transaction, committed only if EVERY step succeeds; ANY failure rolls the whole thing back (no
    orphan case with no genesis custody, no genesis with no audit).

    A DIFFERENT forensic act from promotion: promotion seals external lookup results as intel
    evidence; this creates an empty container for investigation about to happen. It writes, all in
    this transaction: (1) ONE case row (the title, opened_by = opener, opened_at = now UTC); (2) ONE
    case-genesis custody entry via :func:`append_custody_entry` (NEVER a direct row) — the chain's
    hash-linked, append-only origin recording who opened the case, when, and WHY (the reason), with
    ``evidence_id IS NULL`` because no evidence exists yet; (3) an R10 audit row. NOTHING else — no
    entities, evidence, or findings; those arrive later via 'add to case'. Commits last.

    ``opened_by``/the custody actor stay the pure opener identity (a person); the audit records the
    identity ANNOTATED with the authorizing role (:func:`_audit_actor`), plus the opening reason.
    """
    # 1. CASE — an empty container. A microsecond-precise human key keeps it unique.
    case = Case(
        case_number=f"CASE-{now.strftime('%Y%m%dT%H%M%S%f')}",
        title=title,
        classification="restricted",
        opened_at=now,
        opened_by=opener,
    )
    session.add(case)
    session.flush()

    # 2. GENESIS CUSTODY — the case's opening event (who/when/why), hash-linked and append-only.
    # evidence_id=None ⇒ a case-scoped genesis chain; this is the point custody BEGINS for the case.
    details = f"case opened: {reason}"
    origin = append_custody_entry(
        session,
        evidence_id=None,
        case_id=case.id,
        action=CustodyAction.ACQUIRED,
        actor=opener,
        recorded_at=now,
        details=details,
    )

    # 3. AUDIT (R10) — provenance: who opened the case, under what authority (role), and why.
    record_audit(
        session,
        actor=_audit_actor(opener, role),
        action=_OPEN_CASE_AUDIT_ACTION,
        target=f"case:{case.id}",
        case_id=case.id,
        occurred_at=now,
        details=(
            f"title={title}; reason={reason}; opened_by={opener}; opened_at={now.isoformat()}"
        ),
    )

    session.commit()
    return OpenCaseOutcome(
        case_id=case.id,
        title=case.title,
        opened_by=opener,
        opened_at=now,
        reason=reason,
        custody_entry_id=origin.id,
        custody_action=origin.action,
        custody_actor=origin.actor,
        custody_recorded_at=origin.recorded_at,
        custody_details=origin.details,
        custody_prev_hash=origin.prev_hash,
        custody_entry_hash=origin.entry_hash,
    )


# -- crypto funds-flow trace (case read, SELECT-only) -----------------------

# The trace's producing module and the reference evidence type it is anchored to. Trace entities
# carry a per-hop ``distance_hops`` attribute; a crypto Wallet WITHOUT one (e.g. a standalone wallet
# seeded by another path) is not part of a trace and is excluded.
_CRYPTO_MODULE = "analysis.crypto"
_CRYPTO_REFERENCE_TYPE = "crypto-reference"
_HOP_ATTR = "distance_hops"

# Substrings that mark a finding as a "fan-out was capped here" truncation disclosure (breadth
# truncation or Etherscan page-cap), as opposed to the single trace-summary finding.
_TRUNCATION_MARKERS = ("truncation", "capped", "not exhaustive", "incomplete")


@dataclass(frozen=True)
class CryptoOrigin:
    entity_id: int
    value: str
    normalized_value: str
    chain: str | None
    confidence: float | None
    tier: str
    sanction_provenance: str | None
    reference_evidence_id: int | None


@dataclass(frozen=True)
class CryptoWallet:
    entity_id: int
    value: str
    normalized_value: str
    chain: str | None
    hop: int
    confidence: float | None
    tier: str


@dataclass(frozen=True)
class CryptoTransaction:
    entity_id: int
    txid: str
    chain: str | None
    amount: str | None
    hop: int
    source_addresses: tuple[str, ...]
    target_addresses: tuple[str, ...]
    timestamp: datetime
    original_tz: str
    confidence: float | None
    tier: str


@dataclass(frozen=True)
class CryptoTraceFinding:
    finding_id: int
    module_id: str
    severity: str
    title: str
    description: str
    confidence: float | None
    method_description: str | None
    limitations: str | None
    observed_at: datetime
    observed_at_original_tz: str
    truncation: bool


@dataclass(frozen=True)
class CryptoTraceSummary:
    total_wallets: int
    total_transactions: int
    total_funded_edges: int
    max_hop: int
    truncation_findings: int
    finding_count: int


@dataclass(frozen=True)
class CryptoTraceData:
    """A case's stored crypto trace, shaped (origin + wallets + transactions + summary + findings).

    ``present`` is ``False`` for a case with no stored trace — the read returns a clean empty
    structure (zeroed summary, no origin), never an error."""

    case_id: int
    present: bool
    origin: CryptoOrigin | None
    wallets: tuple[CryptoWallet, ...]
    transactions: tuple[CryptoTransaction, ...]
    findings: tuple[CryptoTraceFinding, ...]
    summary: CryptoTraceSummary


def _hop_of(entity: Entity) -> int:
    """The entity's hop distance from the origin, read from its ``distance_hops`` attribute."""
    raw = (entity.attributes or {}).get(_HOP_ATTR)
    return int(raw) if isinstance(raw, int) else 0


def _str_list(value: object) -> tuple[str, ...]:
    """A JSONB address list → a tuple of strings (defensive against a non-list attribute)."""
    if isinstance(value, list):
        return tuple(str(item) for item in value)
    return ()


def _is_truncation_finding(title: str, description: str) -> bool:
    """True iff the finding is a fan-out truncation/cap disclosure (not the trace summary)."""
    haystack = f"{title}\n{description}".lower()
    return any(marker in haystack for marker in _TRUNCATION_MARKERS)


def read_crypto_trace(session: Session, case_id: int) -> CryptoTraceData:
    """Read the case's stored crypto funds-flow trace, structured for a legible view (SELECT-only).

    Raises :class:`CaseNotFoundError` for a missing case (a 404, like every other case read). For an
    existing case with NO crypto trace, returns ``present=False`` with a zeroed summary — an honest
    empty structure, never a 500. The whole trace is probabilistic (R4); every wallet/transaction
    carries its per-hop confidence so the view can show decay, and timestamps keep their UTC +
    original-tz companion (R8).

    Reads are case-scoped and the crypto trace is isolated by producing module + the per-hop
    ``distance_hops`` marker, so a wallet seeded by another path (no hop) never leaks in.
    """
    _ensure_case(session, case_id)

    entities = list(session.scalars(select(Entity).where(Entity.case_id == case_id)).all())
    trace_entities = [
        e
        for e in entities
        if e.source_module == _CRYPTO_MODULE and _HOP_ATTR in (e.attributes or {})
    ]
    wallet_rows = [e for e in trace_entities if e.entity_type == "Wallet"]
    tx_rows = [e for e in trace_entities if e.entity_type == "Transaction"]

    if not wallet_rows and not tx_rows:
        return CryptoTraceData(
            case_id=case_id,
            present=False,
            origin=None,
            wallets=(),
            transactions=(),
            findings=(),
            summary=CryptoTraceSummary(0, 0, 0, 0, 0, 0),
        )

    funded_rows = [
        r
        for r in session.scalars(select(Relationship).where(Relationship.case_id == case_id)).all()
        if r.rel_type == "FUNDED" and r.source_module == _CRYPTO_MODULE
    ]

    evidence_by_id = {
        ev.id: ev
        for ev in session.scalars(select(Evidence).where(Evidence.case_id == case_id)).all()
    }

    finding_rows = [
        f
        for f in session.scalars(
            select(ProbabilisticFinding).where(ProbabilisticFinding.case_id == case_id)
        ).all()
        if f.module_id == _CRYPTO_MODULE
    ]

    wallets = tuple(
        CryptoWallet(
            entity_id=e.id,
            value=e.value,
            normalized_value=e.normalized_value,
            chain=(e.attributes or {}).get("chain"),
            hop=_hop_of(e),
            confidence=e.confidence,
            tier=tier_for_confidence(e.confidence),
        )
        # Rank by hop (origin first), then by confidence so the view can tier the fan-out.
        for e in sorted(wallet_rows, key=lambda e: (_hop_of(e), -(e.confidence or 0.0), e.id))
    )

    transactions = tuple(
        CryptoTransaction(
            entity_id=e.id,
            txid=e.value,
            chain=(e.attributes or {}).get("chain"),
            amount=(e.attributes or {}).get("amount"),
            hop=_hop_of(e),
            source_addresses=_str_list((e.attributes or {}).get("input_addresses")),
            target_addresses=_str_list((e.attributes or {}).get("output_addresses")),
            timestamp=e.first_seen,
            original_tz=e.first_seen_original_tz,
            confidence=e.confidence,
            tier=tier_for_confidence(e.confidence),
        )
        for e in sorted(tx_rows, key=lambda e: (_hop_of(e), e.first_seen, e.id))
    )

    findings = tuple(
        CryptoTraceFinding(
            finding_id=f.id,
            module_id=f.module_id,
            severity=f.severity,
            title=f.title,
            description=f.description,
            confidence=f.confidence,
            method_description=f.method_description,
            limitations=f.limitations,
            observed_at=f.observed_at,
            observed_at_original_tz=f.observed_at_original_tz,
            truncation=_is_truncation_finding(f.title, f.description),
        )
        # Summary first (truncation=False), then the truncation notes, each in id order.
        for f in sorted(
            finding_rows, key=lambda f: (_is_truncation_finding(f.title, f.description), f.id)
        )
    )

    # The reference the FUNDED edges cite carries the sanction provenance (R2/R9); fall back to a
    # crypto-reference evidence row if there are no edges (a zero-hop trace).
    ref_evidence = None
    if funded_rows:
        ref_evidence = evidence_by_id.get(funded_rows[0].evidence_id)
    if ref_evidence is None:
        ref_evidence = next(
            (ev for ev in evidence_by_id.values() if ev.evidence_type == _CRYPTO_REFERENCE_TYPE),
            None,
        )

    origin_row = min(wallet_rows, key=_hop_of) if wallet_rows else None
    origin = None
    if origin_row is not None:
        origin = CryptoOrigin(
            entity_id=origin_row.id,
            value=origin_row.value,
            normalized_value=origin_row.normalized_value,
            chain=(origin_row.attributes or {}).get("chain"),
            confidence=origin_row.confidence,
            tier=tier_for_confidence(origin_row.confidence),
            sanction_provenance=ref_evidence.source_description if ref_evidence else None,
            reference_evidence_id=ref_evidence.id if ref_evidence else None,
        )

    max_hop = max((w.hop for w in wallets), default=0)
    max_hop = max(max_hop, max((t.hop for t in transactions), default=0))
    truncation_findings = sum(1 for f in findings if f.truncation)

    return CryptoTraceData(
        case_id=case_id,
        present=True,
        origin=origin,
        wallets=wallets,
        transactions=transactions,
        findings=findings,
        summary=CryptoTraceSummary(
            total_wallets=len(wallets),
            total_transactions=len(transactions),
            total_funded_edges=len(funded_rows),
            max_hop=max_hop,
            truncation_findings=truncation_findings,
            finding_count=len(findings),
        ),
    )


@dataclass(frozen=True)
class ReviewOutcome:
    """The recorded result of a review decision (captured by value, safe after commit)."""

    suggestion_id: int
    case_id: int
    decision: str
    status: str
    reviewed_by: str
    reviewed_at: datetime
    changed: bool
    audit_recorded: bool


def review_suggestion(
    session: Session,
    *,
    case_id: int,
    suggestion_id: int,
    decision: str,
    approver: str,
    role: str,
    note: str | None,
    now: datetime,
) -> ReviewOutcome:
    """Record a human review decision on ONE suggestion — the API's only write (R6/R10).

    Updates ONLY that suggestion's ``status``/``reviewed_by``/``reviewed_at`` and writes ONE audit
    row (who, when, what decision, which suggestion). Idempotent: re-submitting the SAME decision by
    the SAME approver is a no-op (no write, no duplicate audit row); a different decision is applied
    and audited. It never promotes the suggestion's CONTENT into the case — a deliberate, separate
    action — it records the decision only.
    """
    target_status = _DECISION_STATUS[decision]
    suggestion = session.get(AiSuggestion, suggestion_id)
    if suggestion is None or suggestion.case_id != case_id:
        raise SuggestionNotFoundError(
            f"suggestion {suggestion_id} does not exist in case {case_id}"
        )

    already = suggestion.status == target_status and suggestion.reviewed_by == approver
    if already:
        # No state change → nothing to write, and no audit row (R10 records ACTIONS, not no-ops).
        assert suggestion.reviewed_at is not None  # a decided row always carries a review time
        return ReviewOutcome(
            suggestion_id=suggestion_id,
            case_id=case_id,
            decision=decision,
            status=suggestion.status,
            reviewed_by=approver,
            reviewed_at=suggestion.reviewed_at,
            changed=False,
            audit_recorded=False,
        )

    suggestion.status = target_status
    suggestion.reviewed_by = approver
    suggestion.reviewed_at = now
    details = f"decision={decision}"
    if note:
        details = f"{details}; note={note}"
    record_audit(
        session,
        actor=_audit_actor(approver, role),
        action=_REVIEW_ACTION,
        target=f"ai_suggestion:{suggestion_id}",
        case_id=case_id,
        occurred_at=now,
        details=details,
    )
    session.commit()
    return ReviewOutcome(
        suggestion_id=suggestion_id,
        case_id=case_id,
        decision=decision,
        status=target_status,
        reviewed_by=approver,
        reviewed_at=now,
        changed=True,
        audit_recorded=True,
    )
