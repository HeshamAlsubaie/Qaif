"""The real Neo4j mirror backend — projects a :class:`GraphPlan` into Neo4j via Cypher MERGE.

Neo4j is a traversable MIRROR of the Postgres source of truth; this backend only ever writes a
projection and reads it back. Idempotency is structural: nodes MERGE on the ``key`` property
(guarded by a uniqueness constraint), edges MERGE on the ``edge_key`` property, so re-projecting
reconciles rather than duplicates. A relationship type is injected into Cypher only after being
validated against the contract enum (:func:`validate_rel_type`), so it can never be an injection
vector.

The whole class needs a live Neo4j server, so it is exercised by the ``@pytest.mark.integration``
tests, not the default unit run; the shared, database-free logic (property flattening, type
validation, edge grouping) lives in :mod:`.backend` and is unit-tested there and via the
in-memory backend.
"""

from __future__ import annotations

from typing import Any

from neo4j import Driver, GraphDatabase

from .backend import edge_to_props, group_edges_by_type, node_to_props
from .config import Neo4jConfig
from .models import GraphPlan


class Neo4jGraphBackend:  # pragma: no cover - requires a live Neo4j server (integration only)
    """A :class:`~modules.correlation.graph.backend.GraphBackend` backed by real Neo4j."""

    def __init__(self, config: Neo4jConfig, driver: Driver | None = None) -> None:
        self._config = config
        self._label = config.node_label
        self._database = config.database
        self._driver = driver or GraphDatabase.driver(
            config.uri, auth=(config.user, config.password)
        )

    def _run(self, cypher: str, /, **params: Any) -> list[dict[str, Any]]:  # noqa: ANN401 (Cypher params are arbitrary)
        with self._driver.session(database=self._database) as session:
            return [record.data() for record in session.run(cypher, **params)]

    def ensure_schema(self) -> None:
        label = self._label
        self._run(
            f"CREATE CONSTRAINT graph_node_key IF NOT EXISTS "
            f"FOR (n:{label}) REQUIRE n.key IS UNIQUE"
        )
        self._run(f"CREATE INDEX graph_node_case IF NOT EXISTS FOR (n:{label}) ON (n.case_id)")
        self._run(
            f"CREATE INDEX graph_node_identity IF NOT EXISTS "
            f"FOR (n:{label}) ON (n.entity_type, n.normalized_value)"
        )

    def apply_plan(self, plan: GraphPlan) -> None:
        label = self._label
        if plan.nodes:
            self._run(
                f"UNWIND $nodes AS node "
                f"MERGE (n:{label} {{key: node.key}}) "
                f"SET n.case_id = node.case_id, n.entity_type = node.entity_type, "
                f"n.identity_class = node.identity_class, n.tier = node.tier, "
                f"n.value = node.value, n.normalized_value = node.normalized_value, "
                f"n.confidence = node.confidence, n.source_modules = node.source_modules, "
                f"n.pg_entity_ids = node.pg_entity_ids, n.evidence_ids = node.evidence_ids, "
                f"n.evidence_orphan = node.evidence_orphan, "
                f"n.attributes_json = node.attributes_json, "
                f"n.provenance_json = node.provenance_json",
                nodes=[node_to_props(n) for n in plan.nodes],
            )
        for rel_type, edges in group_edges_by_type(plan.edges).items():
            self._run(
                f"UNWIND $edges AS edge "
                f"MATCH (s:{label} {{key: edge.source_key}}) "
                f"MATCH (t:{label} {{key: edge.target_key}}) "
                f"MERGE (s)-[r:`{rel_type}` {{edge_key: edge.edge_key}}]->(t) "
                f"SET r.case_id = edge.case_id, r.kind = edge.kind, r.tier = edge.tier, "
                f"r.confidence = edge.confidence, r.source_module = edge.source_module, "
                f"r.evidence_id = edge.evidence_id, "
                f"r.method_description = edge.method_description, "
                f"r.limitations = edge.limitations, r.pg_relationship_id = edge.pg_relationship_id",
                edges=[edge_to_props(e) for e in edges],
            )

    def clear_case(self, case_id: int) -> None:
        self._run(f"MATCH (n:{self._label} {{case_id: $case_id}}) DETACH DELETE n", case_id=case_id)

    def clear_all(self) -> None:
        self._run(f"MATCH (n:{self._label}) DETACH DELETE n")

    def fetch_nodes(self, case_id: int, tier: str | None = None) -> list[dict[str, Any]]:
        rows = self._run(
            f"MATCH (n:{self._label} {{case_id: $case_id}}) "
            f"WHERE $tier IS NULL OR n.tier = $tier "
            f"RETURN properties(n) AS props ORDER BY n.key",
            case_id=case_id,
            tier=tier,
        )
        return [row["props"] for row in rows]

    def fetch_edges(self, case_id: int, tier: str | None = None) -> list[dict[str, Any]]:
        rows = self._run(
            f"MATCH (s:{self._label} {{case_id: $case_id}})-[r]->(t:{self._label}) "
            f"WHERE $tier IS NULL OR r.tier = $tier "
            f"RETURN type(r) AS rel_type, properties(r) AS props, "
            f"s.key AS source_key, t.key AS target_key ORDER BY r.edge_key",
            case_id=case_id,
            tier=tier,
        )
        result: list[dict[str, Any]] = []
        for row in rows:
            props = dict(row["props"])
            props["rel_type"] = row["rel_type"]
            props["source_key"] = row["source_key"]
            props["target_key"] = row["target_key"]
            result.append(props)
        return result

    def fetch_orphan_nodes(self, case_id: int) -> list[dict[str, Any]]:
        rows = self._run(
            f"MATCH (n:{self._label} {{case_id: $case_id}}) "
            f"WHERE n.evidence_orphan = true "
            f"RETURN properties(n) AS props ORDER BY n.key",
            case_id=case_id,
        )
        return [row["props"] for row in rows]

    def close(self) -> None:
        self._driver.close()
