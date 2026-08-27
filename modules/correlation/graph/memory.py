"""An in-memory graph backend with true MERGE semantics — reference store + unit-test double.

It implements the exact idempotent behaviour the Neo4j mirror must have — MERGE a node by its
``key`` and an edge by its ``edge_key``, so re-applying a plan overwrites rather than duplicates —
without needing a running database. Unit tests project against it to prove the merge, the
``SAME_AS`` split, the tier separation, the back-references, and idempotency; the integration
tests then prove the identical outcomes against real Neo4j. It also serves as a dependency-free
graph source for tests via :class:`StaticGraphSource`.
"""

from __future__ import annotations

from typing import Any

from .backend import edge_to_props, group_edges_by_type, node_to_props
from .models import CaseGraphData, GraphPlan


class InMemoryGraphBackend:
    """A dict-backed graph with MERGE-by-key semantics (idempotent, tier-filterable)."""

    def __init__(self) -> None:
        # key -> node property map; edge_key -> edge property map (+ rel_type).
        self._nodes: dict[str, dict[str, Any]] = {}
        self._edges: dict[str, dict[str, Any]] = {}
        self.schema_ready = False

    def ensure_schema(self) -> None:
        self.schema_ready = True

    def apply_plan(self, plan: GraphPlan) -> None:
        for node in plan.nodes:
            props = node_to_props(node)
            self._nodes[node.key] = props  # MERGE on key: overwrite, never duplicate
        for rel_type, edges in group_edges_by_type(plan.edges).items():
            for edge in edges:
                # An edge can only exist between projected nodes (MATCH ... MATCH in Cypher).
                if edge.source_key not in self._nodes or edge.target_key not in self._nodes:
                    continue
                props = edge_to_props(edge)
                props["rel_type"] = rel_type
                self._edges[edge.edge_key] = props  # MERGE on edge_key

    def clear_case(self, case_id: int) -> None:
        removed = {k for k, n in self._nodes.items() if n["case_id"] == case_id}
        self._nodes = {k: n for k, n in self._nodes.items() if k not in removed}
        self._edges = {
            ek: e
            for ek, e in self._edges.items()
            if e["source_key"] not in removed and e["target_key"] not in removed
        }

    def clear_all(self) -> None:
        self._nodes.clear()
        self._edges.clear()

    def fetch_nodes(self, case_id: int, tier: str | None = None) -> list[dict[str, Any]]:
        return sorted(
            (
                dict(n)
                for n in self._nodes.values()
                if n["case_id"] == case_id and (tier is None or n["tier"] == tier)
            ),
            key=lambda n: n["key"],
        )

    def fetch_edges(self, case_id: int, tier: str | None = None) -> list[dict[str, Any]]:
        return sorted(
            (
                dict(e)
                for e in self._edges.values()
                if e["case_id"] == case_id and (tier is None or e["tier"] == tier)
            ),
            key=lambda e: e["edge_key"],
        )

    def fetch_orphan_nodes(self, case_id: int) -> list[dict[str, Any]]:
        return sorted(
            (
                dict(n)
                for n in self._nodes.values()
                if n["case_id"] == case_id and n["evidence_orphan"]
            ),
            key=lambda n: n["key"],
        )

    def close(self) -> None:
        """No resources to release (in-memory)."""


class StaticGraphSource:
    """A dependency-free graph source: hands back preloaded :class:`CaseGraphData` per case."""

    def __init__(self, *cases: CaseGraphData) -> None:
        self._by_case = {data.case_id: data for data in cases}

    def read(self, case_id: int) -> CaseGraphData:
        return self._by_case.get(case_id, CaseGraphData(case_id=case_id))

    def case_ids(self) -> list[int]:
        return sorted(self._by_case)
