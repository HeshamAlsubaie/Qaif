"""DTOs for the shadow agent: the raw (server-side) case view, the sanitized outbound summary,
and the suggestions.

Two worlds are kept strictly apart:

* :class:`RawCaseView` and its parts hold real values (wallet addresses, org names, evidence ids,
  attributes) — they live SERVER-SIDE only and are NEVER serialized to a cloud model.
* :class:`SanitizedSummary` and its parts are DE-IDENTIFIED (opaque tokens + types + structure +
  counts + signal kinds) — this is the ONLY thing that may cross the network (R9). By construction
  it copies no value, no attribute, no timestamp, no free-text from the case.

:class:`AgentSuggestion` is the agent's output: always probabilistic, machine-inferred, awaiting
human review (R4/R6) — a model's guess, never a fact.
"""

from __future__ import annotations

from dataclasses import dataclass, field

# -- raw, server-side case view (has values; never egresses) ----------------


@dataclass(frozen=True)
class RawEntity:
    """A graph node with its real value/attributes — SERVER-SIDE only."""

    key: str
    entity_type: str
    identity_class: str
    tier: str
    value: str
    evidence_ids: tuple[int, ...]
    evidence_orphan: bool
    degree: int


@dataclass(frozen=True)
class RawEdge:
    """A graph edge — SERVER-SIDE only."""

    rel_type: str
    kind: str
    tier: str
    source_key: str
    target_key: str


@dataclass(frozen=True)
class RawCorrelation:
    """A 4.3 correlation — SERVER-SIDE only (``*_entity`` descriptors carry values)."""

    source_key: str
    target_key: str
    signal_kinds: tuple[str, ...]
    independent_signal_count: int
    single_signal: bool
    confidence: float


@dataclass(frozen=True)
class RawTimeline:
    """4.2 timeline shape — SERVER-SIDE only (no values here, but kept with the raw view)."""

    event_count: int
    event_kind_counts: dict[str, int]
    cooccurrence_counts: dict[str, int]
    assumed_tz_count: int


@dataclass(frozen=True)
class RawCaseView:
    """Everything the fixed read functions pulled for a case — SERVER-SIDE only."""

    case_id: int
    entities: tuple[RawEntity, ...] = ()
    edges: tuple[RawEdge, ...] = ()
    correlations: tuple[RawCorrelation, ...] = ()
    timeline: RawTimeline = field(default_factory=lambda: RawTimeline(0, {}, {}, 0))
    evidence_ids: tuple[int, ...] = ()


# -- sanitized, de-identified summary (the ONLY thing that egresses) --------


@dataclass(frozen=True)
class SanitizedEntity:
    """A de-identified entity: an opaque token + safe structural facts. NO value, NO attributes."""

    token: str
    entity_type: str
    role: str
    identity_class: str
    tier: str
    degree: int
    correlation_count: int
    evidence_grounded: bool


@dataclass(frozen=True)
class SanitizedRelationship:
    """A de-identified edge: endpoint TOKENS + type/tier only."""

    source_token: str
    target_token: str
    rel_type: str
    tier: str


@dataclass(frozen=True)
class SanitizedCorrelation:
    """A de-identified 4.3 correlation: endpoint TOKENS + signal kinds + convergence + conf."""

    source_token: str
    target_token: str
    signal_kinds: tuple[str, ...]
    independent_signal_count: int
    single_signal: bool
    confidence: float


@dataclass(frozen=True)
class SanitizedSummary:
    """The de-identified case summary sent to the model. Contains NO raw values (R9).

    ``entity_type_counts``/``relationship_type_counts`` and the timeline shape give the model the
    structural/temporal picture; the tokenized entities/relationships/correlations let it reason
    about specific nodes without ever seeing a value.
    """

    case_id: int
    entity_type_counts: dict[str, int]
    relationship_type_counts: dict[str, int]
    entities: tuple[SanitizedEntity, ...]
    relationships: tuple[SanitizedRelationship, ...]
    correlations: tuple[SanitizedCorrelation, ...]
    timeline_event_count: int
    timeline_event_kind_counts: dict[str, int]
    timeline_cooccurrence_counts: dict[str, int]
    timeline_assumed_tz_count: int
    entities_without_correlations: int
    orphan_entity_count: int


# -- agent output -----------------------------------------------------------


@dataclass(frozen=True)
class AgentSuggestion:
    """One AI-generated investigative lead — ALWAYS probabilistic, machine-inferred, unverified.

    It is a generative model's guess (lower trust than a 4.3 correlation): labelled AI-generated,
    tagged with the model/provider, carrying the model's stated ``reasoning``, and marked
    ``awaits_human_review`` — never presented as fact (R4/R6, Boundary 4).
    """

    lead: str
    reasoning: str
    provider: str
    model_name: str
    output_type: str = "probabilistic"
    machine_inferred: bool = True
    awaits_human_review: bool = True

    def __post_init__(self) -> None:
        if self.output_type != "probabilistic":
            raise ValueError("an AI suggestion is ALWAYS probabilistic — never confirmed (R4/R6)")
        if not (self.machine_inferred and self.awaits_human_review):
            raise ValueError("an AI suggestion is machine-inferred and awaits human review (R6)")
        if not self.lead.strip():
            raise ValueError("an AI suggestion needs a non-empty lead")


@dataclass(frozen=True)
class StoredSuggestion:
    """A suggestion persisted to ``ai_suggestions`` (its row id + the fields written)."""

    suggestion_id: int
    suggestion: AgentSuggestion
    cited_evidence_ids: tuple[int, ...]


@dataclass(frozen=True)
class AgentRun:
    """The result of one agent run: the sanitized payload that was sent + what was stored.

    ``outbound_payload`` is exactly what crossed (or would cross) the network — tests assert it
    contains no sensitive field. ``error`` is set (and ``stored`` empty) when the model failed or
    returned nothing: a non-event, never a fabricated suggestion.
    """

    case_id: int
    provider: str
    model_name: str
    outbound_payload: str
    stored: tuple[StoredSuggestion, ...] = ()
    error: str | None = None
