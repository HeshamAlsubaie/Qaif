"""The graph-backend seam: apply a :class:`GraphPlan` idempotently, plus shared projection helpers.

A :class:`GraphBackend` is anything that can enforce the schema, MERGE a plan's nodes/edges
without duplicating, clear a case, and read the projected graph back for verification. Two
implementations share this interface: the in-memory ``InMemoryGraphBackend`` (a real
MERGE-semantics reference store, used in unit tests) and the ``Neo4jGraphBackend`` (the real
Neo4j mirror). The
node/edge → primitive-property helpers and the relationship-type allow-list live here so both
backends share them and they are covered by unit tests.
"""

from __future__ import annotations

import json
from collections import defaultdict
from typing import Any, Protocol, runtime_checkable

from core.contracts import RelationshipType

from .models import EdgeSpec, GraphPlan, NodeSpec

# The relationship types a projected edge may carry: every contract type (incl. SAME_AS, added
# for the correlation layer). Injecting a rel type into Cypher is only safe because it is
# validated against this closed set first — an unknown type is a hard error, never passed through.
ALLOWED_REL_TYPES: frozenset[str] = frozenset(rt.value for rt in RelationshipType)


class UnknownRelationshipTypeError(ValueError):
    """A projected edge names a relationship type that is not in the contract enum."""


def validate_rel_type(rel_type: str) -> str:
    """Return *rel_type* if it is an allowed contract relationship type, else raise."""
    if rel_type not in ALLOWED_REL_TYPES:
        raise UnknownRelationshipTypeError(
            f"relationship type {rel_type!r} is not a known contract RelationshipType; "
            f"refusing to project it (allowed: {sorted(ALLOWED_REL_TYPES)})"
        )
    return rel_type


def node_to_props(node: NodeSpec) -> dict[str, Any]:
    """Flatten a :class:`NodeSpec` to Neo4j-storable primitive properties.

    Nested structures (the free-form ``attributes`` map and the structured ``provenance`` list)
    are JSON-encoded, since Neo4j properties are primitives or homogeneous primitive lists.
    ``confidence`` is passed through (``None`` ⇒ the property is left unset).
    """
    return {
        "key": node.key,
        "case_id": node.case_id,
        "entity_type": node.entity_type,
        "identity_class": node.identity_class,
        "tier": node.tier,
        "value": node.value,
        "normalized_value": node.normalized_value,
        "confidence": node.confidence,
        "source_modules": list(node.source_modules),
        "pg_entity_ids": list(node.pg_entity_ids),
        "evidence_ids": list(node.evidence_ids),
        "evidence_orphan": node.evidence_orphan,
        "attributes_json": json.dumps(node.attributes, sort_keys=True, default=str),
        "provenance_json": json.dumps(
            [
                {
                    "source_module": p.source_module,
                    "pg_entity_id": p.pg_entity_id,
                    "evidence_ids": list(p.evidence_ids),
                }
                for p in node.provenance
            ],
            sort_keys=True,
        ),
    }


def edge_to_props(edge: EdgeSpec) -> dict[str, Any]:
    """Flatten an :class:`EdgeSpec` to primitive properties for a MERGE ``SET``."""
    return {
        "edge_key": edge.edge_key,
        "case_id": edge.case_id,
        "kind": edge.kind,
        "tier": edge.tier,
        "source_key": edge.source_key,
        "target_key": edge.target_key,
        "confidence": edge.confidence,
        "source_module": edge.source_module,
        "evidence_id": edge.evidence_id,
        "method_description": edge.method_description,
        "limitations": edge.limitations,
        "pg_relationship_id": edge.pg_relationship_id,
    }


def group_edges_by_type(edges: tuple[EdgeSpec, ...]) -> dict[str, list[EdgeSpec]]:
    """Group edges by validated relationship type (Cypher can't parametrize a rel type)."""
    grouped: dict[str, list[EdgeSpec]] = defaultdict(list)
    for edge in edges:
        grouped[validate_rel_type(edge.rel_type)].append(edge)
    return dict(grouped)


@runtime_checkable
class GraphBackend(Protocol):
    """A store the projection can MERGE a plan into idempotently and read back for verification."""

    def ensure_schema(self) -> None:
        """Create the uniqueness constraint + indexes (idempotent)."""
        ...

    def apply_plan(self, plan: GraphPlan) -> None:
        """MERGE every node and edge of *plan*; a re-run reconciles, never duplicates."""
        ...

    def clear_case(self, case_id: int) -> None:
        """Delete all nodes (and their edges) for *case_id*."""
        ...

    def clear_all(self) -> None:
        """Delete every projected node and edge."""
        ...

    def fetch_nodes(self, case_id: int, tier: str | None = None) -> list[dict[str, Any]]:
        """Return node property maps for *case_id*, optionally filtered to a single tier."""
        ...

    def fetch_edges(self, case_id: int, tier: str | None = None) -> list[dict[str, Any]]:
        """Return edge property maps (with ``rel_type``) for *case_id*, optionally tier-filtered."""
        ...

    def fetch_orphan_nodes(self, case_id: int) -> list[dict[str, Any]]:
        """Return the ORPHAN nodes (``evidence_orphan=true``) for the custody-break audit query."""
        ...

    def close(self) -> None:
        """Release any underlying resources."""
        ...
