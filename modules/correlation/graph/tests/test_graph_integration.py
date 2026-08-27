"""Real-Neo4j integration tests for the graph projection, co-located under the module.

These are collected by ``pytest modules/correlation/graph -m integration`` (module-scoped) and by
the global ``pytest -m integration`` via ``testpaths``. They project a small mixed set into the
REAL containerized Neo4j (the compose ``full`` profile) and assert — in real Cypher — the strong
merge, the weak ``SAME_AS`` split, the tier separation, idempotency, and the rebuild path. They
skip (never fail) when Neo4j is unreachable / unconfigured, so a checkout without the container
stays green.

Connection comes from ``NEO4J_URI`` / ``NEO4J_USER`` / ``NEO4J_PASSWORD`` (R7). The tests use a
dedicated high case id and clear it on teardown, so they never disturb real case data.
"""

from __future__ import annotations

from collections.abc import Iterator

import pytest

from core.contracts import EntityType, RelationshipType
from modules.correlation.graph import (
    CaseGraphData,
    CorrelationGraphModule,
    EntityRow,
    Neo4jConfig,
    RelationshipRow,
    StaticGraphSource,
)
from modules.correlation.graph.neo4j_backend import Neo4jGraphBackend

_IT_CASE = 990101  # a dedicated, disposable case id for the integration graph


def _config() -> Neo4jConfig | None:
    try:
        return Neo4jConfig.from_env()
    except ValueError:
        return None


@pytest.fixture
def backend() -> Iterator[Neo4jGraphBackend]:
    from neo4j.exceptions import Neo4jError, ServiceUnavailable

    config = _config()
    if config is None:
        pytest.skip("set NEO4J_URI/NEO4J_USER/NEO4J_PASSWORD to run the live Neo4j graph test")
    graph_backend = Neo4jGraphBackend(config)
    try:
        graph_backend.ensure_schema()
        graph_backend.clear_case(_IT_CASE)  # start clean
    except (ServiceUnavailable, Neo4jError, OSError) as exc:
        graph_backend.close()
        pytest.skip(f"neo4j unreachable/unauthorized: {exc}")
    try:
        yield graph_backend
    finally:
        graph_backend.clear_case(_IT_CASE)  # teardown: never leave test data behind
        graph_backend.close()


def _mixed_case() -> CaseGraphData:
    wallet = "0xabc1230000000000000000000000000000000000"
    return CaseGraphData(
        case_id=_IT_CASE,
        entities=(
            # A shared strong-identity wallet from TWO sources -> one node.
            EntityRow(1, _IT_CASE, EntityType.WALLET.value, wallet, wallet, "analysis.crypto", 0.9),
            EntityRow(
                2, _IT_CASE, EntityType.WALLET.value, wallet, wallet, "ingestion.darkweb", 0.5
            ),
            # Two same-named weak-identity orgs -> two nodes + SAME_AS.
            EntityRow(
                3, _IT_CASE, EntityType.VICTIM_ORG.value, "Acme", "acme", "ingestion.darkweb", 0.5
            ),
            EntityRow(
                4,
                _IT_CASE,
                EntityType.VICTIM_ORG.value,
                "Acme",
                "acme",
                "analysis.keyword_collection",
                0.4,
            ),
            # A confirmed file hash (no confidence) for the tier separation.
            EntityRow(
                5, _IT_CASE, EntityType.FILE_HASH.value, "d" * 64, "d" * 64, "ingestion.ioc", None
            ),
        ),
        relationships=(
            # Probabilistic edge from the merged wallet to an org.
            RelationshipRow(
                10, _IT_CASE, 1, 3, RelationshipType.CLAIMED.value, "ingestion.darkweb", 700, 0.5
            ),
        ),
    )


@pytest.mark.integration
def test_integration_merge_same_as_and_tiers_in_real_neo4j(backend: Neo4jGraphBackend) -> None:
    module = CorrelationGraphModule(StaticGraphSource(_mixed_case()), backend, _config())  # type: ignore[arg-type]
    report = module.project_case(_IT_CASE)

    nodes = backend.fetch_nodes(_IT_CASE)
    wallets = [n for n in nodes if n["entity_type"] == "Wallet"]
    orgs = [n for n in nodes if n["entity_type"] == "VictimOrg"]

    # STRONG merge: one wallet node, provenance listing both real sources.
    assert len(wallets) == 1
    assert sorted(wallets[0]["source_modules"]) == ["analysis.crypto", "ingestion.darkweb"]
    assert sorted(wallets[0]["pg_entity_ids"]) == [1, 2]

    # WEAK: two Acme nodes joined by a probabilistic SAME_AS (never merged).
    assert len(orgs) == 2
    same_as = [e for e in backend.fetch_edges(_IT_CASE) if e["rel_type"] == "SAME_AS"]
    assert len(same_as) == 1 and same_as[0]["tier"] == "probabilistic"
    assert same_as[0]["method_description"] == "name match across sources"

    # TIER separation in real Cypher: confirmed-only excludes probabilistic nodes AND SAME_AS.
    confirmed_nodes = backend.fetch_nodes(_IT_CASE, tier="confirmed")
    assert {n["entity_type"] for n in confirmed_nodes} == {"FileHash"}
    assert backend.fetch_edges(_IT_CASE, tier="confirmed") == []

    # FIX 2: the FileHash has no incident relationship -> ORPHAN (custody trace broken). It is
    # projected-but-flagged, surfaced by the real-Cypher audit query, and recorded as a finding;
    # the wallet (grounded via the CLAIMED edge's evidence) is NOT flagged.
    orphans = backend.fetch_orphan_nodes(_IT_CASE)
    orphan_types = {o["entity_type"] for o in orphans}
    assert "FileHash" in orphan_types, "an ungrounded node must be flagged, not silently sound"
    assert "Wallet" not in orphan_types, "a node grounded via evidence must NOT be an orphan"
    assert all(o["evidence_orphan"] is True for o in orphans)
    assert report.orphans, "an explicit custody-trace-break finding must be recorded"
    assert any(
        "custody trace broken" in o.message and o.entity_type == "FileHash" for o in report.orphans
    )
    print(  # noqa: T201 — surfaces live counts in `pytest -rP`
        f"\n[live neo4j] nodes={len(nodes)} wallets={len(wallets)} orgs={len(orgs)} "
        f"same_as={len(same_as)} confirmed_nodes={len(confirmed_nodes)} orphans={len(orphans)}"
    )


@pytest.mark.integration
def test_integration_projection_is_idempotent_in_real_neo4j(backend: Neo4jGraphBackend) -> None:
    module = CorrelationGraphModule(StaticGraphSource(_mixed_case()), backend, _config())  # type: ignore[arg-type]
    module.project_case(_IT_CASE)
    counts_1 = (len(backend.fetch_nodes(_IT_CASE)), len(backend.fetch_edges(_IT_CASE)))
    module.project_case(_IT_CASE)  # re-run against real Neo4j
    counts_2 = (len(backend.fetch_nodes(_IT_CASE)), len(backend.fetch_edges(_IT_CASE)))
    assert counts_1 == counts_2, "re-projecting must reconcile, not duplicate (MERGE)"


@pytest.mark.integration
def test_integration_rebuild_reconstructs_identical_graph(backend: Neo4jGraphBackend) -> None:
    module = CorrelationGraphModule(StaticGraphSource(_mixed_case()), backend, _config())  # type: ignore[arg-type]
    module.project_case(_IT_CASE)
    before = (len(backend.fetch_nodes(_IT_CASE)), len(backend.fetch_edges(_IT_CASE)))
    # Wipe the mirror for this case and rebuild it from the (StaticGraphSource) source of truth.
    module.rebuild_case(_IT_CASE)
    after = (len(backend.fetch_nodes(_IT_CASE)), len(backend.fetch_edges(_IT_CASE)))
    assert before == after and before[0] > 0, "the mirror is reconstructible from the source"
