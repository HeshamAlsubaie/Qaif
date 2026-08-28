"""DTOs for the case report: the assembled :class:`CaseData` bundle + the report metadata.

These decouple the pure renderer from SQLAlchemy / Neo4j: the reader gathers a case into a
:class:`CaseData` (frozen, database-free), and the renderer turns it into the canonical report
document. Nothing here recomputes analysis — every value is something the case already contains,
rendered as the record of record.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime


@dataclass(frozen=True)
class CustodyEntry:
    """One append-only chain-of-custody event, in chain order (R3)."""

    sequence: int
    action: str
    actor: str
    recorded_at: datetime
    details: str | None
    prev_hash: str
    entry_hash: str


@dataclass(frozen=True)
class EvidenceItem:
    """One evidence artifact + its integrity (R2) and its ordered custody chain (R3)."""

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
    custody_chain: tuple[CustodyEntry, ...]
    custody_verified: bool
    custody_error: str | None


@dataclass(frozen=True)
class FindingItem:
    """A finding. ``confidence``/``method_description``/``limitations`` are set only when
    probabilistic (R4). ``cited_evidence_ids`` are the evidence ids it rests on."""

    finding_id: int
    module_id: str
    severity: str
    title: str
    description: str
    observed_at: datetime
    observed_at_original_tz: str
    cited_evidence_ids: tuple[int, ...]
    confidence: float | None = None
    method_description: str | None = None
    limitations: str | None = None


@dataclass(frozen=True)
class EntityItem:
    """A normalized entity. ``tier`` is confirmed|probabilistic; ``cited_evidence_ids`` is its
    DERIVED evidence grounding (empty ⇒ unsupported)."""

    entity_id: int
    entity_type: str
    value: str
    normalized_value: str
    tier: str
    cited_evidence_ids: tuple[int, ...]


@dataclass(frozen=True)
class RelationshipItem:
    """A directed relationship edge; ``evidence_id`` is its mandatory provenance."""

    relationship_id: int
    rel_type: str
    source_entity_id: int
    target_entity_id: int
    tier: str
    evidence_id: int
    confidence: float | None


@dataclass(frozen=True)
class TimelineEventItem:
    """One reconciled timeline event (R8-complete), with its derived evidence grounding."""

    event_key: str
    utc: datetime
    original_tz: str | None
    original_local: str
    tz_assumed: bool
    precision: str
    source_module: str
    event_kind: str
    entity_ids: tuple[int, ...]
    cited_evidence_ids: tuple[int, ...]


@dataclass(frozen=True)
class TimelineAmbiguity:
    """A timeline ambiguity (assumed-tz / indeterminate-order / skew / tie) — shown, not hidden."""

    kind: str
    summary: str
    confidence: float
    event_keys: tuple[str, ...]
    entity_ids: tuple[int, ...]


@dataclass(frozen=True)
class CorrelationItem:
    """A 4.3 correlation — probabilistic, machine-inferred, awaiting review; with its signals."""

    source_key: str
    target_key: str
    source_entity: str
    target_entity: str
    signal_kinds: tuple[str, ...]
    independent_signal_count: int
    single_signal: bool
    confidence: float
    cited_evidence_ids: tuple[int, ...]


@dataclass(frozen=True)
class AiSuggestionItem:
    """One ai_suggestions row — AI-generated, unverified; ``status`` records human review (R6)."""

    suggestion_id: int
    provider: str
    model_name: str
    output_text: str
    reasoning: str
    output_type: str
    machine_inferred: bool
    status: str
    reviewed_by: str | None
    reviewed_at: datetime | None
    cited_evidence_ids: tuple[int, ...]


@dataclass(frozen=True)
class AuditEntry:
    """One audit-log action for the case (R10)."""

    action: str
    actor: str
    target: str
    occurred_at: datetime
    occurred_at_original_tz: str
    request_id: str | None
    ip_address: str | None


@dataclass(frozen=True)
class CaseInfo:
    """The case header fields."""

    case_id: int
    case_number: str
    title: str
    status: str
    classification: str
    opened_at: datetime
    opened_by: str
    closed_at: datetime | None


@dataclass(frozen=True)
class CaseData:
    """The whole assembled case, ready to render — read-only, database-free."""

    case: CaseInfo
    evidence: tuple[EvidenceItem, ...] = ()
    confirmed_findings: tuple[FindingItem, ...] = ()
    probabilistic_findings: tuple[FindingItem, ...] = ()
    entities: tuple[EntityItem, ...] = ()
    relationships: tuple[RelationshipItem, ...] = ()
    timeline_events: tuple[TimelineEventItem, ...] = ()
    timeline_ambiguities: tuple[TimelineAmbiguity, ...] = ()
    timeline_summary: str | None = None
    correlations: tuple[CorrelationItem, ...] = ()
    ai_suggestions: tuple[AiSuggestionItem, ...] = ()
    audit: tuple[AuditEntry, ...] = ()


@dataclass(frozen=True)
class ReportMeta:
    """Generation metadata that makes the report a deterministic function of its inputs.

    ``generated_at`` + its R8 companion, and the QAIF version/commit, are inputs — the same case
    with the same metadata renders byte-identically. Injected (not read from a clock inside the
    pure renderer) so a determinism test can fix them.
    """

    generated_at: datetime
    generated_at_original_tz: str = "UTC"
    qaif_version: str = "unknown"
    qaif_commit: str = "unknown"
    module_id: str = "report.case"
    module_version: str = "1.0.0"
    tags: dict[str, str] = field(default_factory=dict)
