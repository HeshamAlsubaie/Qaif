"""Pydantic response/request models — the stable, typed contract the frontend consumes.

These models are the API's public surface (and its OpenAPI schema). Two invariants are baked into
the *shape* here, not just the runtime code:

* **R4 tier separation.** ``GraphNode``/``GraphEdge``/``TimelineEvent`` each carry an explicit
  ``tier`` field, and ``FindingsResponse`` splits confirmed and probabilistic into DISTINCT lists.
  There is no combined findings list, so a confirmed-only consumer can filter cleanly and a
  probabilistic item can never masquerade as confirmed.
* **R6 AI isolation.** ``SuggestionResponse`` is its own resource, flagged ``ai_generated`` /
  ``unverified`` and carrying review ``status`` — suggestions never appear in ``FindingsResponse``.

The one write model, :class:`ReviewRequest`, records a human's decision on a suggestion; its
``decision`` is a closed enum (approved|rejected), so a malformed body is a 422, never a 500.
"""

from __future__ import annotations

from datetime import datetime
from typing import Annotated, Any, Literal

from pydantic import BaseModel, ConfigDict, Field, StringConstraints

from modules.lookup.detect import IndicatorType

Tier = Literal["confirmed", "probabilistic"]
ReviewDecision = Literal["approved", "rejected"]


class _Model(BaseModel):
    """Base: forbid unknown fields so the contract stays explicit."""

    model_config = ConfigDict(extra="forbid")


# -- health -----------------------------------------------------------------


class HealthResponse(_Model):
    status: Literal["ok"] = "ok"


# -- case header ------------------------------------------------------------


class CaseCounts(_Model):
    evidence: int
    entities: int
    relationships: int
    confirmed_findings: int
    probabilistic_findings: int
    ai_suggestions: int


class CaseSummaryResponse(_Model):
    case_id: int
    case_number: str
    title: str
    status: str
    classification: str
    opened_at: datetime
    opened_by: str
    closed_at: datetime | None
    counts: CaseCounts


# -- graph ------------------------------------------------------------------


class GraphNode(_Model):
    """An entity as a graph node. ``tier`` keeps confirmed vs probabilistic explicit (R4)."""

    entity_id: int
    entity_type: str
    value: str
    normalized_value: str
    tier: Tier
    cited_evidence_ids: list[int]


class GraphEdge(_Model):
    """A relationship as a directed edge, carrying its tier and mandatory evidence back-ref."""

    relationship_id: int
    rel_type: str
    source_entity_id: int
    target_entity_id: int
    tier: Tier
    evidence_id: int
    confidence: float | None


class GraphResponse(_Model):
    case_id: int
    nodes: list[GraphNode]
    edges: list[GraphEdge]


# -- timeline ---------------------------------------------------------------


class TimelineEventResponse(_Model):
    event_key: str
    utc: datetime
    original_tz: str | None
    original_local: str
    tz_assumed: bool
    precision: str
    source_module: str
    event_kind: str
    entity_ids: list[int]
    has_linked_entity: bool


class TimelineAmbiguityResponse(_Model):
    """A surfaced timing ambiguity — shown, never stripped (assumed-tz/overlap/skew/tie)."""

    kind: str
    summary: str
    confidence: float
    method_description: str
    limitations: str
    event_keys: list[str]
    entity_ids: list[int]


class TimelineResponse(_Model):
    case_id: int
    summary: str | None
    events: list[TimelineEventResponse]
    ambiguities: list[TimelineAmbiguityResponse]


# -- evidence ---------------------------------------------------------------


class CustodyEntryResponse(_Model):
    sequence: int
    action: str
    actor: str
    recorded_at: datetime
    details: str | None
    prev_hash: str
    entry_hash: str


class EvidenceItemResponse(_Model):
    evidence_id: int
    original_filename: str
    evidence_type: str
    sha256: str
    size_bytes: int
    source: str | None
    acquired_at: datetime
    acquired_at_original_tz: str
    acquired_by: str
    storage_version_id: str | None
    custody_verified: bool
    custody_error: str | None
    custody_chain: list[CustodyEntryResponse]


class EvidenceResponse(_Model):
    case_id: int
    evidence: list[EvidenceItemResponse]


# -- findings ---------------------------------------------------------------


class FindingResponse(_Model):
    """A finding. Probabilistic-only fields are ``None`` on confirmed findings (R4)."""

    finding_id: int
    module_id: str
    severity: str
    title: str
    description: str
    observed_at: datetime
    observed_at_original_tz: str
    cited_evidence_ids: list[int]
    confidence: float | None
    method_description: str | None
    limitations: str | None


class FindingsResponse(_Model):
    """Confirmed and probabilistic in DISTINCT lists — never merged (R4)."""

    case_id: int
    confirmed: list[FindingResponse]
    probabilistic: list[FindingResponse]


# -- correlations (4.3) -----------------------------------------------------


class CorrelationResponse(_Model):
    """One probable link (always probabilistic, awaiting human review) with its signals."""

    source_key: str
    target_key: str
    source_entity: str
    target_entity: str
    signal_kinds: list[str]
    independent_signal_count: int
    single_signal: bool
    confidence: float
    cited_evidence_ids: list[int]


class CorrelationsResponse(_Model):
    case_id: int
    tier: Literal["probabilistic"] = "probabilistic"
    awaiting_human_review: bool = True
    note: str
    correlations: list[CorrelationResponse]


# -- ai suggestions (R6) ----------------------------------------------------


class SuggestionResponse(_Model):
    """An ``ai_suggestions`` row, flagged AI-generated + unverified; ``status`` records review."""

    suggestion_id: int
    provider: str
    model_name: str
    output_text: str
    reasoning: str
    output_type: str
    ai_generated: Literal[True] = True
    unverified: bool
    awaiting_review: bool
    status: str
    reviewed_by: str | None
    reviewed_at: datetime | None
    cited_evidence_ids: list[int]


class SuggestionsResponse(_Model):
    case_id: int
    notice: str
    items: list[SuggestionResponse]


class AssistantResponse(_Model):
    """A single READ-ONLY Shadow-Assistant answer.

    ``status`` is ``"ok"`` when the model answered, or ``"unavailable"`` when the LLM is not
    configured/reachable (a clean degrade — never a 500). The assistant reads case data and calls an
    external model as a READ; it writes nothing to the case and is never audited. Its answers are
    advisory, not case state (R4/R5/R6): the caller renders them as a working session, not evidence.
    """

    case_id: int
    status: str
    answer: str
    provider: str | None = None
    model: str | None = None
    grounded: bool
    disclaimer: str


# -- the one write: review --------------------------------------------------


class ReviewRequest(_Model):
    """A human review decision on one suggestion (R6). ``approver`` may fall back to config."""

    decision: ReviewDecision
    approver: str | None = Field(
        default=None,
        description="Approver identity; falls back to the server's configured identity if omitted.",
    )
    note: str | None = None


class ReviewResponse(_Model):
    """The recorded outcome: the suggestion's new status + who/when, and whether it changed."""

    suggestion_id: int
    case_id: int
    decision: ReviewDecision
    status: str
    reviewed_by: str
    reviewed_at: datetime
    changed: bool
    audit_recorded: bool


# -- IOC lookup (case-independent, read-only-of-QAIF, outbound) --------------


class LookupRequest(_Model):
    """A case-independent IOC lookup request. ``type_override`` forces the indicator's routing.

    ``indicator`` is any raw indicator string (hash / IP / domain / URL / wallet / tx). When its
    form is ambiguous or a Bitcoin txid must be distinguished from a SHA-256 hash, ``type_override``
    pins the type; an unknown value is rejected as a 422 by the closed :class:`IndicatorType` enum,
    never routed as a guess.
    """

    indicator: str
    type_override: IndicatorType | None = None


class LookupSourceResult(_Model):
    """One external source's claim for the indicator — mirrors ``lookup.result.SourceResult``.

    ``tier`` and ``confirmed`` are FIXED by the contract: every lookup payload is an
    external-source CLAIM, never confirmed QAIF evidence (R4-style tier honesty at the lookup
    layer). ``payload`` is the source's own serialized answer (``None`` on error/not-found);
    ``error`` is REDACTED (R7) when ``status`` is ``error``.
    """

    source: str
    family: str
    queried_value: str
    status: str
    timestamp: str
    # Fixed by the lookup contract — must equal ``lookup.result.EXTERNAL_CLAIM_TIER``.
    tier: Literal["external-source-claim"] = "external-source-claim"
    confirmed: Literal[False] = False
    resolved_from: str | None = None
    elapsed_ms: float = 0.0
    payload: dict[str, Any] | None = None
    error: str | None = None


class LookupResponse(_Model):
    """The unified lookup answer — mirrors ``lookup.result.LookupResult``.

    ``recognized`` is ``False`` for an indicator whose type could not be determined; then
    ``results`` is empty and ``note`` explains why (never a wrong-type guess, never a 500). Nothing
    here is QAIF evidence: every per-source result is an external-source claim.
    """

    indicator: str
    detected_type: str
    detail: str
    recognized: bool
    note: str | None = None
    elapsed_ms: float = 0.0
    results: list[LookupSourceResult] = Field(default_factory=list)


# -- crypto funds-flow trace (case read; always probabilistic — R4) ---------


class CryptoOriginResponse(_Model):
    """The seed/OFAC wallet the trace started from, with its sanction provenance.

    Always probabilistic (a trace is an indicator, never confirmed — R4). ``confidence`` is the
    hop-0 wallet's own score; ``sanction_provenance`` and ``reference_evidence_id`` come from the
    crypto-reference Evidence the FUNDED edges cite (R2/R9 provenance)."""

    entity_id: int
    value: str
    normalized_value: str
    chain: str | None
    tier: Literal["probabilistic"] = "probabilistic"
    confidence: float | None
    sanction_provenance: str | None
    reference_evidence_id: int | None


class CryptoWalletResponse(_Model):
    """A traced address. ``hop`` is its distance from the origin and ``confidence`` decays with it,
    so the view can rank/tier by hop (R4)."""

    entity_id: int
    value: str
    normalized_value: str
    chain: str | None
    hop: int
    tier: Tier
    confidence: float | None


class CryptoTransactionResponse(_Model):
    """One on-chain funding transaction (a FUNDED hop): who paid whom, how much, when, how far out.

    ``source_addresses``/``target_addresses`` are the tx's input/output legs so the view can draw
    the flow; ``amount`` is a decimal string in the asset's units; ``timestamp`` is UTC with its
    ``original_tz`` companion (R8). Probabilistic, confidence per hop (R4)."""

    entity_id: int
    txid: str
    chain: str | None
    amount: str | None
    hop: int
    source_addresses: list[str]
    target_addresses: list[str]
    timestamp: datetime
    original_tz: str
    tier: Tier
    confidence: float | None


class CryptoTraceFindingResponse(_Model):
    """A trace finding — the trace summary or a breadth/page truncation note. ``truncation`` flags
    the honest "fan-out was capped here" disclosures so the view can count and surface them."""

    finding_id: int
    module_id: str
    severity: str
    title: str
    description: str
    tier: Literal["probabilistic"] = "probabilistic"
    confidence: float | None
    method_description: str | None
    limitations: str | None
    observed_at: datetime
    observed_at_original_tz: str
    truncation: bool


class CryptoTraceSummaryResponse(_Model):
    """Aggregates so the view can headline "→ N addresses across M hops, K branches truncated"
    instead of rendering a hairball of every node."""

    total_wallets: int
    total_transactions: int
    total_funded_edges: int
    max_hop: int
    truncation_findings: int
    finding_count: int


class CryptoTraceResponse(_Model):
    """A case's stored crypto funds-flow trace, shaped for a legible view of a DENSE trace.

    ``present`` is ``False`` for a case with no stored trace (a clean empty structure, never a 500).
    The whole payload is probabilistic (R4): it is a funds-flow reconstruction, an indicator — not
    confirmed evidence and not a determination that any address belongs to a person or service."""

    case_id: int
    present: bool
    tier: Literal["probabilistic"] = "probabilistic"
    origin: CryptoOriginResponse | None
    summary: CryptoTraceSummaryResponse
    wallets: list[CryptoWalletResponse]
    transactions: list[CryptoTransactionResponse]
    findings: list[CryptoTraceFindingResponse]


# -- case search (cross-case, SELECT-only read) -----------------------------


class SearchCaseHit(_Model):
    """A case-header match. Cases are platform bookkeeping, so their timestamps carry no
    original-tz companion (R8 provenance is for INGESTED data, not platform clocks)."""

    case_id: int
    case_number: str
    title: str
    classification: str
    status: str
    opened_at: datetime
    closed_at: datetime | None


class SearchEvidenceHit(_Model):
    """An evidence match (a confirmed custody record — carries no tier). ``acquired_at`` +
    its original-tz companion travel together (R8)."""

    case_id: int
    evidence_id: int
    original_filename: str
    evidence_type: str
    sha256: str
    source_description: str | None
    acquired_at: datetime
    acquired_at_original_tz: str


class SearchEntityHit(_Model):
    """An entity match. ``tier`` is derived from confidence by the ONE shared rule
    (``core.contracts.tier_for_confidence``), so the frontend badges it without inferring (R4).
    Both first/last-seen instants carry their original-tz companion (R8)."""

    case_id: int
    entity_id: int
    entity_type: str
    value: str
    normalized_value: str
    tier: Tier
    confidence: float | None
    first_seen: datetime
    first_seen_original_tz: str
    last_seen: datetime
    last_seen_original_tz: str


class SearchFindingHit(_Model):
    """A finding match. ``tier`` is structural: confirmed findings and probabilistic findings live
    in SEPARATE response arrays (see :class:`SearchResponse`) and are never merged (R4). The
    probabilistic-only fields are ``None`` on a confirmed hit. ``observed_at`` + its original-tz
    companion travel together (R8)."""

    case_id: int
    finding_id: int
    module_id: str
    severity: str
    title: str
    description: str
    tier: Tier
    confidence: float | None
    method_description: str | None
    limitations: str | None
    observed_at: datetime
    observed_at_original_tz: str


class SearchCounts(_Model):
    cases: int
    evidence: int
    entities: int
    findings_confirmed: int
    findings_probabilistic: int


class SearchResponse(_Model):
    """Cross-case search results, grouped by resource. Confirmed and probabilistic findings are in
    DISTINCT arrays — never one undifferentiated list (R4). ``truncated`` flags any group that hit
    the per-group ``limit`` (more matches exist than were returned).

    ``ai_suggestions`` are deliberately EXCLUDED: AI output is quarantined to its own resource and
    review queue (R6) and must not surface in a general case-data search.
    """

    query: str
    case_id: int | None
    counts: SearchCounts
    cases: list[SearchCaseHit] = Field(default_factory=list)
    evidence: list[SearchEvidenceHit] = Field(default_factory=list)
    entities: list[SearchEntityHit] = Field(default_factory=list)
    findings_confirmed: list[SearchFindingHit] = Field(default_factory=list)
    findings_probabilistic: list[SearchFindingHit] = Field(default_factory=list)
    truncated: dict[str, bool] = Field(default_factory=dict)


# -- cross-case EXACT match (SELECT-only; GET /match) ------------------------


class MatchEntityHit(_Model):
    """One entity whose ``normalized_value`` EXACTLY equals the normalized indicator, with its case
    context. ``tier`` is the entity's R4 tier (confirmed|probabilistic), so a caller can say
    'appears in case X as a CONFIRMED FileHash'. ``matched_value`` is the entity's stored raw value;
    ``normalized_value`` is the exact match key both sides shared."""

    case_id: int
    case_title: str
    entity_id: int
    entity_type: str
    matched_value: str
    normalized_value: str
    tier: Tier


class MatchResponse(_Model):
    """Cross-case EXACT-match results — the 'have we seen this indicator before?' answer.

    EXACT normalized-value equality ONLY — never substring, fuzzy, or 'same family' — so there are
    NO false positives BY CONSTRUCTION: ``"evil.example"`` cannot match a stored
    ``"evil.example.com"``. ``normalized`` is the key used for matching (the indicator normalized
    the SAME way the entity store normalizes on ingest); ``detected_type`` is detect.py's type, or
    ``None`` for an unrecognized form (still matched best-effort). ``match_count`` is the number of
    matching entities. SELECT-only: reads entities + their case, writes NOTHING (R5)."""

    indicator: str
    normalized: str
    detected_type: str | None
    match_count: int
    matches: list[MatchEntityHit] = Field(default_factory=list)


# -- promote-to-case (the SECOND audited write; POST /cases/promote) ---------


class PromoteTargetNew(_Model):
    """Open a NEW case for this investigation."""

    mode: Literal["new"]
    title: str = Field(min_length=1, max_length=512)


class PromoteTargetExisting(_Model):
    """Augment an EXISTING case (404 if it does not exist)."""

    mode: Literal["existing"]
    case_id: int


# Discriminated on ``mode`` so a malformed target is a clean 422, never an ambiguous parse.
PromoteTarget = Annotated[PromoteTargetNew | PromoteTargetExisting, Field(discriminator="mode")]


class PromoteRequest(_Model):
    """Promote an IOC lookup into a case — the operator's deliberate 'open a case' decision.

    ``lookup_results`` are the per-source results from ``POST /lookup`` (external-source claims),
    snapshotted and SHA-256-sealed as intel-snapshot evidence. ``lookup_performed_at`` is when the
    lookup was retrieved (provenance). ``detected_type`` is the client's detected type; the server
    re-normalizes the indicator (via detect.py, same as ``/match``) and derives the entity type."""

    indicator: str = Field(min_length=1, max_length=512)
    detected_type: str | None = None
    lookup_results: list[LookupSourceResult] = Field(default_factory=list)
    lookup_performed_at: datetime
    target: PromoteTarget
    promoter: str | None = Field(
        default=None,
        description=(
            "The investigator opening this case (R10). Stand-in for the authenticated principal "
            "until IAM/auth is wired; may also be supplied via the 'x-qaif-actor' header, or fall "
            "back to the server's configured promoter identity."
        ),
    )


class PromoteResponse(_Model):
    """The promotion result: the case it landed in, and the sealed evidence + custody it started.

    ``created`` is ``True`` when a NEW case was opened (``False`` when an existing case was
    augmented). ``sha256`` is the seal over the canonical source-result snapshot (R2).
    ``custody_started`` is always ``True`` — custody BEGINS at promotion, an ACQUIRED origin (R3);
    casual lookups carry none."""

    case_id: int
    created: bool
    entity_id: int
    evidence_id: int
    sha256: str
    finding_count: int
    custody_started: Literal[True] = True


# -- add to case (the FOURTH audited write; POST /cases/{case_id}/evidence) --


class AddToCaseRequest(_Model):
    """Add ONE finding to an existing opened case — "adding = collecting". Inside a case, the
    investigator deliberately seals a SINGLE external-source result as intel-snapshot evidence under
    the case's custody. One finding per call = one ACQUIRED custody event (no batch).

    ``lookup_result`` is ONE source's result object (as from ``POST /lookup``). ``case_id`` comes
    from the PATH (the case must already exist). ``actor`` is the investigator collecting it (their
    own identity, R10); it may instead arrive via the ``x-qaif-actor`` header or fall back to the
    configured identity — resolved like the promoter. A collection cannot be anonymous."""

    indicator: str = Field(min_length=1, max_length=512)
    detected_type: str | None = None
    lookup_result: LookupSourceResult
    lookup_performed_at: datetime
    actor: str | None = Field(
        default=None,
        description=(
            "The investigator collecting this finding (R10). Stand-in for the authenticated "
            "principal until IAM/auth is wired; may also be supplied via the 'x-qaif-actor' "
            "header, or fall back to the server's configured identity."
        ),
    )


class AddToCaseCustodyEntry(_Model):
    """The ACQUIRED custody entry sealing this add — the ONE custody event that "collecting" writes.
    Returned with its hash so the caller can confirm the finding is under the case's chain (R3)."""

    custody_entry_id: int
    action: str
    actor: str
    recorded_at: datetime
    prev_hash: str
    entry_hash: str


class AddToCaseResponse(_Model):
    """The result of adding ONE finding to a case: the sealed intel-snapshot evidence + its ACQUIRED
    custody event, the probabilistic entity, and the probabilistic finding(s) created/reused.

    Everything sealed is PROBABILISTIC intel-snapshot (a claim record, R4) — never confirmed by the
    act of collecting. ``sha256`` is the seal over the single-result snapshot (R2); idempotent by
    (case, sha256), so re-adding the identical finding returns the same evidence and custody."""

    case_id: int
    evidence_id: int
    entity_id: int
    sha256: str
    finding_ids: list[int]
    custody_entry: AddToCaseCustodyEntry


# -- open a case (the THIRD audited write; POST /cases) ----------------------

# A non-empty, whitespace-stripped string: "   " is rejected as empty (→ 422), so a blank title or
# reason can never masquerade as present. Used for the two mandatory open-case fields.
_NonBlankStr = Annotated[
    str, StringConstraints(strip_whitespace=True, min_length=1, max_length=512)
]


class OpenCaseRequest(_Model):
    """Open an EMPTY, attributed case container — the deliberate boundary where
    investigation-under-custody begins. Distinct from promote: this creates a container for
    investigation about to happen; it seals NO evidence.

    ``reason`` is MANDATORY (R10): a case opened with no stated rationale is a forensic gap.
    ``title`` and ``reason`` are both non-blank. ``opener`` is the investigator opening the case
    (their own identity, R10); it may instead arrive via the ``x-qaif-actor`` header or fall back to
    the server's configured identity — resolved exactly like the promoter. A case cannot be opened
    anonymously: if no opener resolves, the request is a 422."""

    title: _NonBlankStr
    reason: _NonBlankStr = Field(
        description="WHY this case is being opened — the opening rationale (R10 provenance)."
    )
    opener: str | None = Field(
        default=None,
        description=(
            "The investigator opening this case (R10). Stand-in for the authenticated principal "
            "until IAM/auth is wired; may also be supplied via the 'x-qaif-actor' header, or fall "
            "back to the server's configured promoter identity."
        ),
    )


class OpenCaseCustodyOrigin(_Model):
    """The case's GENESIS custody entry — its first, hash-linked custody event. Returned so the
    caller can confirm the genesis is recorded and verify its hash. There is no ``evidence_id``:
    this is a case-scoped event that precedes any evidence."""

    custody_entry_id: int
    action: str
    actor: str
    recorded_at: datetime
    details: str | None
    prev_hash: str
    entry_hash: str


class OpenCaseResponse(_Model):
    """The result of opening a case: the empty container + its genesis custody event.

    ``opened_by`` is the opener identity (a person); ``reason`` is the recorded opening rationale;
    ``custody_origin`` is the single genesis entry (who/when/why, hash-linked). No entities, no
    evidence, no findings are created — those arrive later via 'add to case'."""

    case_id: int
    title: str
    opened_by: str
    opened_at: datetime
    reason: str
    custody_origin: OpenCaseCustodyOrigin


# -- Wazuh alert feed (READ-ONLY; GET /wazuh/alerts) ------------------------
# A Wazuh alert is a SIGNAL that launches investigation — NOT evidence, NOT custody. This is a
# read-only feed (like /lookup): it queries the Wazuh Indexer and writes NOTHING to QAIF.


class WazuhMitre(_Model):
    """The rule's MITRE ATT&CK mapping, carried verbatim from the alert (forensic context, not a
    QAIF attribution). Each field is a list Wazuh emits; any may be empty when the rule maps only
    some of them."""

    id: list[str] = Field(default_factory=list)
    tactic: list[str] = Field(default_factory=list)
    technique: list[str] = Field(default_factory=list)


class WazuhRule(_Model):
    """The Wazuh rule that fired: its id, severity ``level``, description, groups, and — when the
    rule carries one — its MITRE ATT&CK mapping. ``mitre`` is ``None`` when the alert had none
    (never fabricated)."""

    id: str
    level: int | None
    description: str
    groups: list[str] = Field(default_factory=list)
    mitre: WazuhMitre | None = None


class WazuhAgent(_Model):
    """The Wazuh agent (monitored host) the alert came from. ``ip`` is the agent's address when the
    alert carried one (also extracted separately as a searchable ``ip`` indicator); else
    ``None``."""

    id: str
    name: str
    ip: str | None = None


class WazuhIndicator(_Model):
    """An indicator extracted from the alert (via ``detect.py``) — hand-off to the search engine.

    ``type`` is ``detect.py``'s verdict (ip / domain / url / file_hash / …); ``value`` is normalized
    the SAME way the search/match engine normalizes, so it can be researched directly."""

    value: str
    type: str


class WazuhAlert(_Model):
    """One normalized Wazuh alert. R8: ``normalized_utc`` is the ``@timestamp`` in UTC (trailing
    ``Z``); ``original_timestamp`` keeps the alert's original-offset time verbatim. Nothing here is
    QAIF evidence — it is a signal, reproduced for the UI to triage and research."""

    id: str
    index: str | None
    rule: WazuhRule
    agent: WazuhAgent
    full_log: str
    normalized_utc: str | None
    original_timestamp: str | None
    extracted_indicators: list[WazuhIndicator] = Field(default_factory=list)


class WazuhAlertsResponse(_Model):
    """The recent-alerts feed. ``status`` is ``ok`` / ``dormant`` (source not configured) /
    ``unavailable`` (Indexer unreachable or auth failure) — a dormant/unavailable feed returns an
    EMPTY ``alerts`` list and a clean 200, never a 500 (the UI shows "Wazuh source unavailable").
    ``count`` is ``len(alerts)``; ``detail`` is a short note for the non-ok states."""

    status: Literal["ok", "dormant", "unavailable"]
    configured: bool
    count: int
    detail: str | None = None
    alerts: list[WazuhAlert] = Field(default_factory=list)


# -- sandbox public free-analysis (NO case, NO custody, NOT evidence) --------
# The landing "drop a file for analysis" path: an arbitrary file submitted to Triage for intel,
# OUTSIDE any case. This is a DIFFERENT act from case-evidence ingest (which refuses by default,
# R9). It creates no case, no custody, and no evidence — a public submission can never be
# laundered into evidence through here.


class SandboxSubmitResponse(_Model):
    """The acknowledgement for a public file submission: the Triage ``sample_id`` to poll with, and
    an initial ``status``. Nothing here is QAIF evidence — it is a public, no-custody triage of an
    arbitrary file. ``status`` is ``pending`` (accepted and queued for analysis); the caller then
    polls ``GET /sandbox/report/{sample_id}`` for the real Triage status/report."""

    sample_id: str
    status: str


class SandboxReportResponse(_Model):
    """A poll of a public submission. ``status`` is whatever Triage reports (``pending`` /
    ``running`` / ``reported`` / ``failed`` / …). ``report`` is the full ``overview.json`` (score,
    signatures, behaviour) ONCE the sample is ``reported``; while still running it is ``None``. This
    is public intel, not evidence and not under custody."""

    sample_id: str
    status: str
    report: dict[str, Any] | None = None
