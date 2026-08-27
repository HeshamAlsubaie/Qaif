"""Read-DTOs (from Postgres) and plan-DTOs (to Neo4j) for the graph projection.

These decouple the pure planner from both SQLAlchemy and the Neo4j driver: the source layer
reads Postgres into :class:`EntityRow`/:class:`RelationshipRow`/:class:`CaseGraphData`, the
planner turns those into a :class:`GraphPlan` of :class:`NodeSpec`/:class:`EdgeSpec`, and a
backend applies the plan. Nothing here imports a database or driver, so the correlation logic is
unit-testable in memory.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

# -- read side (Postgres source of truth) -----------------------------------


@dataclass(frozen=True)
class EntityRow:
    """One ``entities`` row as read from Postgres (the projected source of truth)."""

    entity_id: int
    case_id: int
    entity_type: str
    value: str
    normalized_value: str
    source_module: str
    confidence: float | None
    attributes: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class RelationshipRow:
    """One ``relationships`` row as read from Postgres."""

    relationship_id: int
    case_id: int
    source_entity_id: int
    target_entity_id: int
    rel_type: str
    source_module: str
    evidence_id: int
    confidence: float | None


@dataclass(frozen=True)
class CaseGraphData:
    """All entities + relationships of ONE case, read from Postgres for projection."""

    case_id: int
    entities: tuple[EntityRow, ...] = ()
    relationships: tuple[RelationshipRow, ...] = ()


# -- plan side (projected into Neo4j) ---------------------------------------


@dataclass(frozen=True)
class NodeProvenance:
    """Per-contributing-source provenance for a node — what came from where (auditable merge)."""

    source_module: str
    pg_entity_id: int
    evidence_ids: tuple[int, ...]


@dataclass(frozen=True)
class NodeSpec:
    """A node to MERGE into the graph, keyed by the stable ``key``.

    ``identity_class`` (strong|weak) and ``tier`` (confirmed|probabilistic) are ORTHOGONAL: the
    first decides whether the value was allowed to merge; the second is the R4 evidential tier.
    ``source_modules``/``pg_entity_ids``/``evidence_ids`` are the back-references to the custodied
    Postgres source of truth, so a merged node stays auditable and reversible.
    """

    key: str
    case_id: int
    entity_type: str
    identity_class: str
    tier: str
    value: str
    normalized_value: str
    confidence: float | None
    source_modules: tuple[str, ...]
    pg_entity_ids: tuple[int, ...]
    evidence_ids: tuple[int, ...]
    provenance: tuple[NodeProvenance, ...]
    # An ORPHAN node has an empty derived evidence set — no traceable path back to custodied
    # evidence. It is still projected (withholding would hide the break) but flagged, so an audit
    # query can surface it and it is never mistaken for a soundly-grounded node.
    evidence_orphan: bool = False
    attributes: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class EdgeSpec:
    """An edge to MERGE into the graph, keyed by the stable ``edge_key`` (idempotent).

    ``kind`` is ``"relationship"`` (projected from a Postgres relationship row) or ``"same_as"``
    (a correlation-layer weak-identity name link). ``tier`` mirrors R4; a SAME_AS is always
    probabilistic and carries the reviewer-facing ``method_description``/``limitations``.
    """

    edge_key: str
    case_id: int
    rel_type: str
    kind: str
    tier: str
    source_key: str
    target_key: str
    confidence: float | None = None
    source_module: str | None = None
    evidence_id: int | None = None
    method_description: str | None = None
    limitations: str | None = None
    pg_relationship_id: int | None = None


@dataclass(frozen=True)
class GraphPlan:
    """The full deterministic projection for one case: nodes to MERGE + edges to MERGE."""

    case_id: int
    nodes: tuple[NodeSpec, ...] = ()
    edges: tuple[EdgeSpec, ...] = ()


@dataclass(frozen=True)
class OrphanFinding:
    """An explicit custody-trace-break flag: a projected node with no derivable evidence id.

    Omission-visibility applied to custody — the investigator must SEE a node whose grounding is
    broken, never receive a node that silently claims to be grounded. The node is still projected
    (and marked ``evidence_orphan``), and this finding records the break in human-readable form.
    """

    node_key: str
    entity_type: str
    value: str
    message: str


@dataclass(frozen=True)
class ProjectionReport:
    """The result of projecting one case: the plan plus any orphan custody-break findings."""

    plan: GraphPlan
    orphans: tuple[OrphanFinding, ...] = ()

    @property
    def case_id(self) -> int:
        return self.plan.case_id
