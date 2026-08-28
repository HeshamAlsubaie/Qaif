"""DTOs for the attribution engine: input views + signals + correlations + findings.

These decouple the pure inference engine from Neo4j (4.1) and Postgres/timeline (4.2): the reader
turns the graph and timeline into :class:`GraphView`/:class:`TimelineView`, the engine turns those
into :class:`Signal`s, :class:`Correlation`s, and probabilistic :class:`CorrelationFinding`s.
Nothing here touches a database, so the inference logic is unit-testable in memory.

Every correlation is PROBABILISTIC and machine-inferred (R4 + R6): a probable link surfaced for a
human to promote or reject, never asserted as fact.
"""

from __future__ import annotations

from dataclasses import dataclass, field

# -- signal kinds -----------------------------------------------------------

SIGNAL_SHARED_ENTITY = "shared_entity"
SIGNAL_SAME_AS = "same_as_proximity"
SIGNAL_TIMELINE_PROXIMITY = "timeline_proximity"
SIGNAL_CO_OCCURRENCE = "co_occurrence"


# -- input views (read from 4.1 graph + 4.2 timeline) -----------------------


@dataclass(frozen=True)
class GraphNodeView:
    """A graph node as read from 4.1 (its Neo4j property map, minus the JSON blobs)."""

    key: str
    entity_type: str
    identity_class: str
    tier: str
    value: str
    normalized_value: str
    pg_entity_ids: tuple[int, ...]
    evidence_ids: tuple[int, ...]


@dataclass(frozen=True)
class GraphEdgeView:
    """A graph edge as read from 4.1 (a projected relationship or a SAME_AS)."""

    edge_key: str
    rel_type: str
    kind: str
    tier: str
    source_key: str
    target_key: str
    evidence_id: int | None = None
    pg_relationship_id: int | None = None


@dataclass(frozen=True)
class GraphView:
    """The 4.1 case graph the engine reasons over (correlation edges already filtered out)."""

    case_id: int
    nodes: tuple[GraphNodeView, ...] = ()
    edges: tuple[GraphEdgeView, ...] = ()


@dataclass(frozen=True)
class TimelineEventView:
    """A 4.2 timeline event (its entity ids + the row it derives from)."""

    event_key: str
    entity_ids: tuple[int, ...]
    event_kind: str
    source_row_id: int


@dataclass(frozen=True)
class TimelineCooccurrence:
    """A 4.2 co-occurrence finding: two events that co-occur (tie/precision-overlap/skew).

    These are CO-OCCURRENCE, never sequence — the engine uses them only as "near in time / same
    window", never to infer an order (4.2 already established the order is indeterminate).
    """

    kind: str
    event_keys: tuple[str, ...]


@dataclass(frozen=True)
class TimelineView:
    """The 4.2 timeline the engine reasons over: events + co-occurrence (not sequence) pairs."""

    case_id: int
    events: tuple[TimelineEventView, ...] = ()
    cooccurrences: tuple[TimelineCooccurrence, ...] = ()


# -- inference output -------------------------------------------------------


@dataclass(frozen=True)
class Signal:
    """One evidence-grounded, explainable signal that two entities relate.

    ``facts`` are the concrete human-readable facts behind the signal; ``grounding`` is the set of
    stable fact tokens used to judge INDEPENDENCE — two signals whose grounding sets intersect rest
    on the same underlying fact and count as one, so convergence is never inflated by
    double-counting.
    """

    kind: str
    description: str
    facts: tuple[str, ...]
    grounding: frozenset[str]


@dataclass(frozen=True)
class Correlation:
    """A probable relationship between two entities, scored by signal convergence (a lead)."""

    case_id: int
    source_key: str
    target_key: str
    source_entity: str
    target_entity: str
    source_pg_ids: tuple[int, ...]
    target_pg_ids: tuple[int, ...]
    signals: tuple[Signal, ...]
    independent_signal_count: int
    single_signal: bool
    confidence: float
    edge_key: str


@dataclass(frozen=True)
class CorrelationFinding:
    """A PROBABILISTIC finding describing one correlation (R4). Machine-inferred; awaits review.

    A correlation finding is never confirmed: it carries a confidence, a ``method_description``
    enumerating the signals + facts + the independence judgment, and ``limitations`` stating it is
    a probable link a human must promote or reject. ``awaits_human_review``/``machine_inferred`` are
    always true — this module has no promotion path.
    """

    kind: str
    output_type: str  # always "probabilistic"
    summary: str
    method_description: str
    limitations: str
    confidence: float
    correlation: Correlation
    awaits_human_review: bool = True
    machine_inferred: bool = True

    def __post_init__(self) -> None:
        if self.output_type != "probabilistic":
            raise ValueError(
                "a correlation finding is ALWAYS probabilistic — never confirmed (R4/R6)"
            )
        if not 0.0 <= self.confidence <= 1.0:
            raise ValueError("a correlation finding needs a confidence in [0, 1]")
        if not self.method_description.strip() or not self.limitations.strip():
            raise ValueError(
                "a correlation finding needs a method_description and limitations (R4)"
            )
        if not (self.awaits_human_review and self.machine_inferred):
            raise ValueError("a correlation is machine-inferred and awaits human review (R6)")


@dataclass(frozen=True)
class AttributionResult:
    """The attribution output for a case: correlations, their findings, and the edges to project."""

    case_id: int
    correlations: tuple[Correlation, ...] = ()
    findings: tuple[CorrelationFinding, ...] = field(default_factory=tuple)
