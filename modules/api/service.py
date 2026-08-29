"""Service layer: the DB-touching orchestration behind the routes (reads + the single write).

Reads reuse the report module's :class:`CaseReader` (SELECT-only assembly) and run the Layer-4
timeline read-only, so the API and the report can never disagree about the case. The one write —
:func:`review_suggestion` — records a human's R6 decision: it updates ONLY the suggestion's review
status (who/when) and writes ONE R10 audit row, touching nothing else. Everything here raises the
API's typed errors, which the app maps to clean HTTP status codes.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from typing import Any, TypeVar

from sqlalchemy import ColumnElement, Select, or_, select
from sqlalchemy.orm import InstrumentedAttribute, Session

from core.audit.log import record_audit
from core.cases.models import Case
from core.contracts import tier_for_confidence
from core.db.models import (
    AiSuggestion,
    Entity,
    Evidence,
    Finding,
    ProbabilisticFinding,
    Relationship,
)
from modules.correlation.timeline import (
    CorrelationTimelineModule,
    PostgresTimelineSource,
    TimelineConfig,
    TimelineResult,
)
from modules.lookup.detect import detect
from modules.report import CaseData, CaseReader, ReportCaseModule, default_meta
from modules.report.errors import CaseNotFoundError as ReportCaseNotFoundError

from .correlations import CorrelationSource, CorrelationView
from .errors import CaseNotFoundError, SuggestionNotFoundError
from .serialize import correlation_report_items, timeline_report_items

# The audit action recorded for every review decision (R10). Stable regardless of the decision;
# the decision itself is captured in the suggestion status and the audit details.
_REVIEW_ACTION = "ai_suggestion.review"

# Decision (request vocabulary) → suggestion status (the DB's CHECK vocabulary: accepted|rejected).
_DECISION_STATUS = {"approved": "accepted", "rejected": "rejected"}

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


def read_report(
    session: Session,
    case_id: int,
    *,
    correlation_source: CorrelationSource,
    generated_at: datetime,
) -> dict[str, Any]:
    """Render the canonical 6.1 report (JSON) over the case + its Layer-4 timeline/correlations.

    Read-only: the report module reads via ``CaseReader`` and recomputes no analysis; the timeline
    is reconciled read-only and the correlations come from the injected (read-only) source.
    """
    _ensure_case(session, case_id)
    timeline_result = read_timeline(session, case_id)
    events, ambiguities, summary = timeline_report_items(timeline_result)
    correlations = correlation_report_items(correlation_source.read(case_id))
    module = ReportCaseModule.from_session(session)
    artifacts = module.generate(
        case_id,
        default_meta(generated_at),
        timeline_events=events,
        timeline_ambiguities=ambiguities,
        timeline_summary=summary,
        correlations=correlations,
    )
    return artifacts.report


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
        actor=approver,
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
