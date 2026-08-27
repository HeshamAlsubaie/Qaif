"""The pure entity-resolution planner: Postgres rows → a deterministic Neo4j projection plan.

This is where the correlation logic lives, with NO database or driver dependency, so every rule
is unit-testable in memory:

* **STRONG-identity** entities MERGE to ONE node per ``(case, type, normalized_value)`` — the
  same wallet from the crypto module and the darkweb module becomes one node. The merged node
  records EVERY contributing source/entity/evidence id, so the merge is auditable and reversible.
* **WEAK-identity** entities are NEVER auto-merged: each gets its own node (keyed by its Postgres
  entity id). When two weak nodes share a ``(type, normalized_value)`` they are linked by a
  probabilistic ``SAME_AS`` for a human to confirm/reject — two different "Acme"s never silently
  become one node.
* Every node and edge carries a ``tier`` (confirmed|probabilistic) derived from the R4 signal:
  a confirmed contribution carries no confidence, a probabilistic one does. A node is confirmed
  iff at least one contribution is confirmed (a confirmed observation of a wallet makes the node
  confirmed; the probabilistic details stay on edges/attributes).

The plan is deterministic (sorted throughout): the same input always yields the same plan, which
combined with MERGE-by-key makes projection idempotent.
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field
from typing import Any

from .classification import STRONG, Classification
from .config import (
    SAME_AS_LIMITATIONS,
    SAME_AS_METHOD_DESCRIPTION,
    TIER_CONFIRMED,
    TIER_PROBABILISTIC,
    Neo4jConfig,
)
from .models import (
    CaseGraphData,
    EdgeSpec,
    EntityRow,
    GraphPlan,
    NodeProvenance,
    NodeSpec,
    RelationshipRow,
)

# Relationship rel_type value used for the correlation-layer weak-identity link.
_SAME_AS = "SAME_AS"


def _tier(confidence: float | None) -> str:
    """R4 tier from the confidence signal: no confidence ⇒ confirmed, else probabilistic."""
    return TIER_CONFIRMED if confidence is None else TIER_PROBABILISTIC


def _strong_key(row: EntityRow) -> str:
    """Merge key for a strong-identity entity: one node per (case, type, normalized_value)."""
    return f"s|{row.case_id}|{row.entity_type}|{row.normalized_value}"


def _weak_key(row: EntityRow) -> str:
    """Node key for a weak-identity entity: one node per Postgres entity row (never merged)."""
    return f"w|{row.case_id}|{row.entity_id}"


def _evidence_ids_by_entity(data: CaseGraphData) -> dict[int, set[int]]:
    """Derive each entity's evidence back-references.

    The ``entities`` table carries no ``evidence_id`` column (an entity is case-scoped; edges and
    findings carry the evidence link), so a node's evidence provenance is the union of the
    evidence ids of the relationships incident to it, plus any ``evidence_id``/``evidence_ids``
    a module recorded in the entity's ``attributes``. This is derived, not invented — it points
    back to the custodied source of truth.
    """
    result: dict[int, set[int]] = defaultdict(set)
    for rel in data.relationships:
        result[rel.source_entity_id].add(rel.evidence_id)
        result[rel.target_entity_id].add(rel.evidence_id)
    for entity in data.entities:
        for key in ("evidence_id", "evidence_ids"):
            raw = entity.attributes.get(key)
            if isinstance(raw, int) and not isinstance(raw, bool):
                result[entity.entity_id].add(raw)
            elif isinstance(raw, (list, tuple)):
                result[entity.entity_id].update(
                    v for v in raw if isinstance(v, int) and not isinstance(v, bool)
                )
    return result


@dataclass
class _NodeAgg:
    """Accumulates every contribution that maps to one node key (for strong merges)."""

    key: str
    case_id: int
    entity_type: str
    identity_class: str
    normalized_value: str
    rows: list[EntityRow] = field(default_factory=list)
    row_evidence: dict[int, set[int]] = field(default_factory=dict)

    def add(self, row: EntityRow, evidence_ids: set[int]) -> None:
        self.rows.append(row)
        self.row_evidence[row.entity_id] = set(evidence_ids)

    def to_spec(self) -> NodeSpec:
        ordered = sorted(self.rows, key=lambda r: r.entity_id)
        confidences = [r.confidence for r in ordered]
        # Confirmed iff any contribution is confirmed (no confidence); else probabilistic.
        confirmed = any(c is None for c in confidences)
        tier = TIER_CONFIRMED if confirmed else TIER_PROBABILISTIC
        present = [c for c in confidences if c is not None]
        node_confidence = None if confirmed else (max(present) if present else None)
        merged_attributes: dict[str, Any] = {}
        for row in ordered:
            for attr_key, attr_value in row.attributes.items():
                merged_attributes.setdefault(attr_key, attr_value)
        provenance = tuple(
            NodeProvenance(
                source_module=row.source_module,
                pg_entity_id=row.entity_id,
                evidence_ids=tuple(sorted(self.row_evidence.get(row.entity_id, set()))),
            )
            for row in ordered
        )
        all_evidence = sorted({eid for ids in self.row_evidence.values() for eid in ids})
        return NodeSpec(
            key=self.key,
            case_id=self.case_id,
            entity_type=self.entity_type,
            identity_class=self.identity_class,
            tier=tier,
            value=ordered[0].value,
            normalized_value=self.normalized_value,
            confidence=node_confidence,
            source_modules=tuple(sorted({r.source_module for r in ordered})),
            pg_entity_ids=tuple(r.entity_id for r in ordered),
            evidence_ids=tuple(all_evidence),
            provenance=provenance,
            # Orphan: no derivable evidence id ⇒ no traceable path back to custodied evidence.
            evidence_orphan=not all_evidence,
            attributes=merged_attributes,
        )


def build_plan(
    data: CaseGraphData,
    classification: Classification,
    config: Neo4jConfig,
) -> GraphPlan:
    """Turn one case's Postgres rows into a deterministic, idempotent Neo4j projection plan.

    *classification* is injected (not read from a global) so the strong/weak split is an explicit,
    reviewable, testable value. *config* supplies the SAME_AS confidence.
    """
    evidence_by_entity = _evidence_ids_by_entity(data)

    aggs: dict[str, _NodeAgg] = {}
    key_by_entity: dict[int, str] = {}
    for row in sorted(data.entities, key=lambda r: r.entity_id):
        identity_class = classification.identity_class(row.entity_type)
        key = _strong_key(row) if identity_class == STRONG else _weak_key(row)
        key_by_entity[row.entity_id] = key
        agg = aggs.get(key)
        if agg is None:
            agg = _NodeAgg(
                key=key,
                case_id=row.case_id,
                entity_type=row.entity_type,
                identity_class=identity_class,
                normalized_value=row.normalized_value,
            )
            aggs[key] = agg
        agg.add(row, evidence_by_entity.get(row.entity_id, set()))

    nodes = tuple(agg.to_spec() for agg in sorted(aggs.values(), key=lambda a: a.key))

    edges: list[EdgeSpec] = []
    edges.extend(_same_as_edges(nodes, config))
    edges.extend(_relationship_edges(data.relationships, key_by_entity))
    edges.sort(key=lambda e: e.edge_key)

    return GraphPlan(case_id=data.case_id, nodes=nodes, edges=tuple(edges))


def _same_as_edges(nodes: tuple[NodeSpec, ...], config: Neo4jConfig) -> list[EdgeSpec]:
    """Pairwise probabilistic SAME_AS between weak nodes sharing (type, normalized_value)."""
    groups: dict[tuple[str, str], list[NodeSpec]] = defaultdict(list)
    for node in nodes:
        if node.identity_class == STRONG:
            continue
        groups[(node.entity_type, node.normalized_value)].append(node)
    edges: list[EdgeSpec] = []
    for group in groups.values():
        if len(group) < 2:
            continue
        ordered = sorted(group, key=lambda n: n.key)
        for i in range(len(ordered)):
            for j in range(i + 1, len(ordered)):
                left, right = ordered[i], ordered[j]
                edges.append(
                    EdgeSpec(
                        edge_key=f"same_as|{left.key}|{right.key}",
                        case_id=left.case_id,
                        rel_type=_SAME_AS,
                        kind="same_as",
                        tier=TIER_PROBABILISTIC,
                        source_key=left.key,
                        target_key=right.key,
                        confidence=config.same_as_confidence,
                        method_description=SAME_AS_METHOD_DESCRIPTION,
                        limitations=SAME_AS_LIMITATIONS,
                    )
                )
    return edges


def _relationship_edges(
    relationships: tuple[RelationshipRow, ...], key_by_entity: dict[int, str]
) -> list[EdgeSpec]:
    """Project each Postgres relationship onto an edge between the corresponding graph nodes."""
    edges: list[EdgeSpec] = []
    for rel in relationships:
        source_key = key_by_entity.get(rel.source_entity_id)
        target_key = key_by_entity.get(rel.target_entity_id)
        if source_key is None or target_key is None:
            # An edge whose endpoint entity is absent from this case's rows is skipped rather
            # than pointing at a non-existent node — surfaced by the count, never invented.
            continue
        edges.append(
            EdgeSpec(
                edge_key=f"rel|{rel.relationship_id}",
                case_id=rel.case_id,
                rel_type=rel.rel_type,
                kind="relationship",
                tier=_tier(rel.confidence),
                source_key=source_key,
                target_key=target_key,
                confidence=rel.confidence,
                source_module=rel.source_module,
                evidence_id=rel.evidence_id,
                pg_relationship_id=rel.relationship_id,
            )
        )
    return edges
