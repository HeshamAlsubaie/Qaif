"""Tests for the graph-build projection (modules.correlation.graph).

The correlation logic is pure, so these tests run entirely in memory: the planner turns
Postgres read-DTOs into a projection plan, and the in-memory backend applies it with the exact
MERGE-by-key semantics the Neo4j mirror must have. Every claim the task makes has a test:

* two strong-identity entities with the same (type, normalized_value) from different sources
  project to ONE node whose provenance lists BOTH sources/entities/evidence ids;
* two weak-identity entities with the same name project to TWO nodes linked by a probabilistic
  SAME_AS (never merged);
* a probabilistic entity projects tier=probabilistic, a confirmed one tier=confirmed, and a
  confirmed-only query excludes probabilistic nodes AND SAME_AS links;
* projection is idempotent — running it twice yields the same node/relationship counts;
* every node carries back-references to its Postgres entity/evidence ids;
* the rebuild path clears and re-projects to an identical graph;
* the strong/weak split is loaded from the injected classification, not hardcoded inline.

Integration tests (``@pytest.mark.integration``) prove the identical outcomes against the real
Neo4j container; co-located under the module, deselected by default.
"""

from __future__ import annotations

import json

import pytest

from core.contracts import EntityType, RelationshipType
from modules.correlation.graph import (
    DEFAULT_CLASSIFICATION,
    STRONG,
    STRONG_IDENTITY_TYPES,
    WEAK,
    WEAK_IDENTITY_TYPES,
    CaseGraphData,
    Classification,
    CorrelationGraphModule,
    EntityRow,
    InMemoryGraphBackend,
    Neo4jConfig,
    RelationshipRow,
    StaticGraphSource,
    UnknownRelationshipTypeError,
    build_plan,
    node_to_props,
    validate_rel_type,
)

_CASE = 7
_CONFIG = Neo4jConfig(uri="bolt://x", user="u", password="p", same_as_confidence=0.3)


# --- builders --------------------------------------------------------------


def _entity(
    entity_id: int,
    entity_type: EntityType,
    value: str,
    *,
    normalized: str | None = None,
    source_module: str = "analysis.crypto",
    confidence: float | None = None,
    attributes: dict | None = None,
    case_id: int = _CASE,
) -> EntityRow:
    return EntityRow(
        entity_id=entity_id,
        case_id=case_id,
        entity_type=entity_type.value,
        value=value,
        normalized_value=normalized if normalized is not None else value.lower(),
        source_module=source_module,
        confidence=confidence,
        attributes=attributes or {},
    )


def _rel(
    rel_id: int,
    source_entity_id: int,
    target_entity_id: int,
    rel_type: RelationshipType,
    *,
    evidence_id: int = 100,
    confidence: float | None = None,
    source_module: str = "analysis.crypto",
    case_id: int = _CASE,
) -> RelationshipRow:
    return RelationshipRow(
        relationship_id=rel_id,
        case_id=case_id,
        source_entity_id=source_entity_id,
        target_entity_id=target_entity_id,
        rel_type=rel_type.value,
        source_module=source_module,
        evidence_id=evidence_id,
        confidence=confidence,
    )


def _plan(data: CaseGraphData, classification: Classification = DEFAULT_CLASSIFICATION):
    return build_plan(data, classification, _CONFIG)


def _project(data: CaseGraphData) -> tuple[CorrelationGraphModule, InMemoryGraphBackend]:
    backend = InMemoryGraphBackend()
    module = CorrelationGraphModule(StaticGraphSource(data), backend, _CONFIG)
    module.project_case(data.case_id)
    return module, backend


# === the strong/weak classification is complete, documented, and injected =====


def test_classification_covers_every_canonical_type_disjointly() -> None:
    assert set(EntityType) == STRONG_IDENTITY_TYPES | WEAK_IDENTITY_TYPES
    assert not (STRONG_IDENTITY_TYPES & WEAK_IDENTITY_TYPES)
    # A representative spot-check of the documented split.
    assert DEFAULT_CLASSIFICATION.identity_class("Wallet") == STRONG
    assert DEFAULT_CLASSIFICATION.identity_class("FileHash") == STRONG
    assert DEFAULT_CLASSIFICATION.identity_class("VictimOrg") == WEAK
    assert DEFAULT_CLASSIFICATION.identity_class("MalwareFamily") == WEAK
    # RegistryKey is WEAK: registry paths (HKLM\...\Run) recur across thousands of unrelated
    # samples, so a shared path is a lead, never identity. Mutex stays STRONG (GUID-like values).
    assert EntityType.REGISTRY_KEY in WEAK_IDENTITY_TYPES
    assert EntityType.REGISTRY_KEY not in STRONG_IDENTITY_TYPES
    assert DEFAULT_CLASSIFICATION.identity_class("RegistryKey") == WEAK
    assert DEFAULT_CLASSIFICATION.identity_class("Mutex") == STRONG


def test_unknown_type_defaults_to_weak_never_merged() -> None:
    # A type name the classifier does not know must be treated conservatively (never auto-merge).
    assert DEFAULT_CLASSIFICATION.identity_class("SomeFutureType") == WEAK


# === STRONG identity: same (type, normalized_value) from two sources -> ONE node ===


def test_strong_identity_same_value_two_sources_merge_to_one_node() -> None:
    wallet = "0xABCDEF0000000000000000000000000000000000"
    data = CaseGraphData(
        case_id=_CASE,
        entities=(
            _entity(
                1,
                EntityType.WALLET,
                wallet,
                normalized=wallet.lower(),
                source_module="analysis.crypto",
                confidence=0.9,
            ),
            _entity(
                2,
                EntityType.WALLET,
                wallet,
                normalized=wallet.lower(),
                source_module="ingestion.darkweb",
                confidence=0.5,
            ),
        ),
        relationships=(_rel(10, 1, 1, RelationshipType.FUNDED, evidence_id=100, confidence=0.9),),
    )
    _module, backend = _project(data)
    nodes = backend.fetch_nodes(_CASE)
    wallets = [n for n in nodes if n["entity_type"] == "Wallet"]
    assert len(wallets) == 1, "the same wallet from two sources is ONE node"
    node = wallets[0]
    # Provenance lists BOTH sources and BOTH Postgres entity ids (auditable, reversible merge).
    assert sorted(node["source_modules"]) == ["analysis.crypto", "ingestion.darkweb"]
    assert sorted(node["pg_entity_ids"]) == [1, 2]
    provenance = json.loads(node["provenance_json"])
    assert {p["source_module"] for p in provenance} == {"analysis.crypto", "ingestion.darkweb"}
    assert node["identity_class"] == STRONG


def test_strong_merge_key_is_type_and_normalized_value_not_literal() -> None:
    # Different literal casings that normalize equal still merge (normalization is trusted).
    wallet = "0xabc0000000000000000000000000000000000000"
    data = CaseGraphData(
        case_id=_CASE,
        entities=(
            _entity(
                1,
                EntityType.WALLET,
                "0xABC0000000000000000000000000000000000000",
                normalized=wallet,
                source_module="a",
                confidence=0.5,
            ),
            _entity(
                2, EntityType.WALLET, wallet, normalized=wallet, source_module="b", confidence=0.5
            ),
        ),
    )
    _module, backend = _project(data)
    assert len(backend.fetch_nodes(_CASE)) == 1


# === WEAK identity: same name -> TWO nodes + probabilistic SAME_AS (never merged) ===


def test_weak_identity_same_name_two_nodes_linked_by_same_as() -> None:
    data = CaseGraphData(
        case_id=_CASE,
        entities=(
            _entity(
                1,
                EntityType.VICTIM_ORG,
                "Acme",
                normalized="acme",
                source_module="ingestion.darkweb",
                confidence=0.5,
            ),
            _entity(
                2,
                EntityType.VICTIM_ORG,
                "Acme",
                normalized="acme",
                source_module="analysis.keyword_collection",
                confidence=0.4,
            ),
        ),
    )
    _module, backend = _project(data)
    orgs = [n for n in backend.fetch_nodes(_CASE) if n["entity_type"] == "VictimOrg"]
    assert len(orgs) == 2, "two different 'Acme' orgs must NOT be merged"
    edges = backend.fetch_edges(_CASE)
    same_as = [e for e in edges if e["rel_type"] == "SAME_AS"]
    assert len(same_as) == 1
    link = same_as[0]
    assert link["tier"] == "probabilistic"
    assert link["confidence"] == pytest.approx(0.3)
    assert link["method_description"] == "name match across sources"
    assert link["limitations"] == "name collision is not identity; requires human confirmation"
    # The endpoints are the two distinct org nodes.
    assert {link["source_key"], link["target_key"]} == {n["key"] for n in orgs}


def test_weak_identity_distinct_names_get_no_same_as() -> None:
    data = CaseGraphData(
        case_id=_CASE,
        entities=(
            _entity(1, EntityType.VICTIM_ORG, "Acme", normalized="acme", confidence=0.5),
            _entity(2, EntityType.VICTIM_ORG, "Globex", normalized="globex", confidence=0.5),
        ),
    )
    _module, backend = _project(data)
    assert len(backend.fetch_nodes(_CASE)) == 2
    assert [e for e in backend.fetch_edges(_CASE) if e["rel_type"] == "SAME_AS"] == []


def test_three_same_name_weak_nodes_get_pairwise_same_as() -> None:
    data = CaseGraphData(
        case_id=_CASE,
        entities=tuple(
            _entity(
                i,
                EntityType.THREAT_ACTOR,
                "APT-X",
                normalized="apt-x",
                source_module=f"m{i}",
                confidence=0.5,
            )
            for i in (1, 2, 3)
        ),
    )
    _module, backend = _project(data)
    assert len([n for n in backend.fetch_nodes(_CASE) if n["entity_type"] == "ThreatActor"]) == 3
    same_as = [e for e in backend.fetch_edges(_CASE) if e["rel_type"] == "SAME_AS"]
    assert len(same_as) == 3  # pairwise over 3 nodes = 3 links


def test_registry_key_is_weak_same_value_makes_two_nodes_and_same_as() -> None:
    # FIX 1: a registry path (HKLM\...\Run) is shared by thousands of unrelated samples, so the
    # SAME path from two sources must NOT merge — two nodes linked by a probabilistic SAME_AS.
    path = r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run"  # pragma: allowlist secret
    data = CaseGraphData(
        case_id=_CASE,
        entities=(
            _entity(
                1,
                EntityType.REGISTRY_KEY,
                path,
                normalized=path.lower(),
                source_module="ingestion.sandbox",
                confidence=0.5,
            ),
            _entity(
                2,
                EntityType.REGISTRY_KEY,
                path,
                normalized=path.lower(),
                source_module="ingestion.memory",
                confidence=0.5,
            ),
        ),
    )
    _module, backend = _project(data)
    reg_nodes = [n for n in backend.fetch_nodes(_CASE) if n["entity_type"] == "RegistryKey"]
    assert len(reg_nodes) == 2, "a shared registry path must NOT be merged into one node"
    assert all(n["identity_class"] == WEAK for n in reg_nodes)
    same_as = [e for e in backend.fetch_edges(_CASE) if e["rel_type"] == "SAME_AS"]
    assert len(same_as) == 1, "the shared path is a probabilistic lead, linked by SAME_AS"


# === tier separation (R4) ===================================================


def test_tier_derived_from_confidence_and_confirmed_only_query_excludes_probabilistic() -> None:
    data = CaseGraphData(
        case_id=_CASE,
        entities=(
            # Confirmed FileHash (no confidence) + probabilistic MalwareFamily (has confidence).
            _entity(
                1,
                EntityType.FILE_HASH,
                "a" * 64,
                normalized="a" * 64,
                source_module="ingestion.ioc",
                confidence=None,
            ),
            _entity(
                2,
                EntityType.MALWARE_FAMILY,
                "Emotet",
                normalized="emotet",
                source_module="analysis.classifier",
                confidence=0.85,
            ),
        ),
        relationships=(
            _rel(10, 1, 2, RelationshipType.CLASSIFIED_AS, evidence_id=200, confidence=0.85),
        ),
    )
    _module, backend = _project(data)
    tiers = {n["entity_type"]: n["tier"] for n in backend.fetch_nodes(_CASE)}
    assert tiers["FileHash"] == "confirmed"
    assert tiers["MalwareFamily"] == "probabilistic"
    # A confirmed-only NODE query excludes the probabilistic node cleanly.
    confirmed_nodes = backend.fetch_nodes(_CASE, tier="confirmed")
    assert [n["entity_type"] for n in confirmed_nodes] == ["FileHash"]
    # A confirmed-only EDGE query excludes the probabilistic CLASSIFIED_AS edge.
    assert backend.fetch_edges(_CASE, tier="confirmed") == []
    assert len(backend.fetch_edges(_CASE, tier="probabilistic")) == 1


def test_confirmed_only_query_excludes_same_as_links() -> None:
    data = CaseGraphData(
        case_id=_CASE,
        entities=(
            _entity(1, EntityType.VICTIM_ORG, "Acme", normalized="acme", confidence=None),
            _entity(2, EntityType.VICTIM_ORG, "Acme", normalized="acme", confidence=None),
        ),
    )
    _module, backend = _project(data)
    # Both org nodes are confirmed, but the SAME_AS between them is probabilistic.
    assert len(backend.fetch_nodes(_CASE, tier="confirmed")) == 2
    assert backend.fetch_edges(_CASE, tier="confirmed") == []
    same_as = backend.fetch_edges(_CASE, tier="probabilistic")
    assert len(same_as) == 1 and same_as[0]["rel_type"] == "SAME_AS"


def test_node_confirmed_if_any_contribution_is_confirmed() -> None:
    # A strong node merged from a confirmed source and a probabilistic source is CONFIRMED.
    wallet = "0xdead000000000000000000000000000000000000"
    data = CaseGraphData(
        case_id=_CASE,
        entities=(
            _entity(
                1,
                EntityType.WALLET,
                wallet,
                normalized=wallet,
                source_module="ingestion.confirmed",
                confidence=None,
            ),
            _entity(
                2,
                EntityType.WALLET,
                wallet,
                normalized=wallet,
                source_module="analysis.crypto",
                confidence=0.6,
            ),
        ),
    )
    node = _project(data)[1].fetch_nodes(_CASE)[0]
    assert node["tier"] == "confirmed"
    assert node["confidence"] is None  # a confirmed node carries no confidence


# === back-references to Postgres =============================================


def test_every_node_carries_pg_entity_and_evidence_back_references() -> None:
    data = CaseGraphData(
        case_id=_CASE,
        entities=(
            _entity(1, EntityType.WALLET, "0x1", normalized="0x1", confidence=0.5),
            _entity(2, EntityType.WALLET, "0x2", normalized="0x2", confidence=0.5),
        ),
        relationships=(_rel(10, 1, 2, RelationshipType.FUNDED, evidence_id=555, confidence=0.5),),
    )
    nodes = _project(data)[1].fetch_nodes(_CASE)
    for node in nodes:
        assert node["pg_entity_ids"], "a node must point back to its Postgres entity id(s)"
        # Both endpoints of the funded edge inherit its evidence id as their back-reference.
        assert 555 in node["evidence_ids"]


def test_evidence_back_reference_also_read_from_attributes() -> None:
    data = CaseGraphData(
        case_id=_CASE,
        entities=(
            _entity(
                1,
                EntityType.DOMAIN,
                "evil.example",
                normalized="evil.example",
                confidence=0.5,
                attributes={"evidence_ids": [42, 43]},
            ),
        ),
    )
    node = _project(data)[1].fetch_nodes(_CASE)[0]
    assert set(node["evidence_ids"]) == {42, 43}


# === FIX 2: orphan evidence back-reference guard (custody-trace visibility) ===


def test_orphan_node_is_flagged_and_queryable_grounded_node_stays_sound() -> None:
    data = CaseGraphData(
        case_id=_CASE,
        entities=(
            _entity(
                1, EntityType.WALLET, "0x1", normalized="0x1", confidence=0.5
            ),  # grounded (rel)
            _entity(
                2, EntityType.WALLET, "0x2", normalized="0x2", confidence=0.5
            ),  # grounded (rel)
            _entity(3, EntityType.WALLET, "0x3", normalized="0x3", confidence=0.5),  # ORPHAN
        ),
        relationships=(_rel(10, 1, 2, RelationshipType.FUNDED, evidence_id=500, confidence=0.5),),
    )
    backend = InMemoryGraphBackend()
    module = CorrelationGraphModule(StaticGraphSource(data), backend, _CONFIG)
    report = module.project_case(_CASE)

    # Projected-but-flagged: the orphan is NOT withheld — all three nodes exist.
    assert len(backend.fetch_nodes(_CASE)) == 3
    # An audit query surfaces EXACTLY the node with no derivable evidence.
    orphans = backend.fetch_orphan_nodes(_CASE)
    assert [o["value"] for o in orphans] == ["0x3"]
    assert orphans[0]["evidence_orphan"] is True
    # The grounded nodes are queryably distinct: not flagged, and carrying their back-reference.
    grounded = [n for n in backend.fetch_nodes(_CASE) if not n["evidence_orphan"]]
    assert {n["value"] for n in grounded} == {"0x1", "0x2"}
    assert all(500 in n["evidence_ids"] for n in grounded)
    # An explicit finding records the custody-trace break — never a silent orphan.
    assert len(report.orphans) == 1
    assert report.orphans[0].value == "0x3"
    assert "custody trace broken" in report.orphans[0].message
    assert "0x3" in report.orphans[0].message


def test_all_grounded_nodes_produce_no_orphan_findings() -> None:
    data = CaseGraphData(
        case_id=_CASE,
        entities=(
            _entity(1, EntityType.WALLET, "0x1", normalized="0x1", confidence=0.5),
            _entity(2, EntityType.WALLET, "0x2", normalized="0x2", confidence=0.5),
        ),
        relationships=(_rel(10, 1, 2, RelationshipType.FUNDED, evidence_id=7, confidence=0.5),),
    )
    backend = InMemoryGraphBackend()
    report = CorrelationGraphModule(StaticGraphSource(data), backend, _CONFIG).project_case(_CASE)
    assert report.orphans == ()
    assert backend.fetch_orphan_nodes(_CASE) == []
    assert all(n["evidence_orphan"] is False for n in backend.fetch_nodes(_CASE))


def test_orphan_findings_helper_reads_the_flag_from_the_plan() -> None:
    from modules.correlation.graph import orphan_findings

    data = CaseGraphData(
        case_id=_CASE,
        entities=(
            _entity(
                1, EntityType.DOMAIN, "lonely.example", normalized="lonely.example", confidence=0.5
            ),
        ),  # no relationship, no evidence attribute -> orphan
    )
    plan = _plan(data)
    assert plan.nodes[0].evidence_orphan is True
    findings = orphan_findings(plan)
    assert len(findings) == 1 and findings[0].entity_type == "Domain"


# === relationships project onto edges between the resolved nodes =============


def test_relationship_projects_between_merged_nodes() -> None:
    wallet = "0xfeed000000000000000000000000000000000000"
    data = CaseGraphData(
        case_id=_CASE,
        entities=(
            _entity(
                1, EntityType.WALLET, wallet, normalized=wallet, source_module="a", confidence=0.9
            ),
            _entity(
                2, EntityType.WALLET, wallet, normalized=wallet, source_module="b", confidence=0.9
            ),  # same wallet, merges with entity 1
            _entity(
                3,
                EntityType.WALLET,
                "0xother00000000000000000000000000000000000",
                normalized="0xother00000000000000000000000000000000000",
                confidence=0.9,
            ),
        ),
        relationships=(_rel(10, 2, 3, RelationshipType.FUNDED, evidence_id=1, confidence=0.9),),
    )
    _module, backend = _project(data)
    edges = [e for e in backend.fetch_edges(_CASE) if e["rel_type"] == "FUNDED"]
    assert len(edges) == 1
    nodes_by_key = {n["key"]: n for n in backend.fetch_nodes(_CASE)}
    # The edge's source endpoint is the MERGED wallet node (holding entity ids 1 and 2).
    src = nodes_by_key[edges[0]["source_key"]]
    assert sorted(src["pg_entity_ids"]) == [1, 2]


# === idempotency ============================================================


def test_projection_is_idempotent_no_duplicates_on_rerun() -> None:
    data = CaseGraphData(
        case_id=_CASE,
        entities=(
            _entity(1, EntityType.WALLET, "0x1", normalized="0x1", confidence=0.5),
            _entity(2, EntityType.VICTIM_ORG, "Acme", normalized="acme", confidence=0.5),
            _entity(3, EntityType.VICTIM_ORG, "Acme", normalized="acme", confidence=0.5),
        ),
        relationships=(_rel(10, 1, 2, RelationshipType.CLAIMED, evidence_id=1, confidence=0.5),),
    )
    backend = InMemoryGraphBackend()
    module = CorrelationGraphModule(StaticGraphSource(data), backend, _CONFIG)
    module.project_case(_CASE)
    nodes_1, edges_1 = len(backend.fetch_nodes(_CASE)), len(backend.fetch_edges(_CASE))
    module.project_case(_CASE)  # run it again
    nodes_2, edges_2 = len(backend.fetch_nodes(_CASE)), len(backend.fetch_edges(_CASE))
    assert (nodes_1, edges_1) == (nodes_2, edges_2), "a re-run must reconcile, not duplicate"


def test_plan_is_deterministic() -> None:
    data = CaseGraphData(
        case_id=_CASE,
        entities=(
            _entity(2, EntityType.VICTIM_ORG, "Acme", normalized="acme", confidence=0.5),
            _entity(1, EntityType.WALLET, "0x1", normalized="0x1", confidence=0.5),
        ),
    )
    first = _plan(data)
    second = _plan(data)
    assert [n.key for n in first.nodes] == [n.key for n in second.nodes]
    assert [e.edge_key for e in first.edges] == [e.edge_key for e in second.edges]


# === rebuild path ===========================================================


def test_rebuild_case_clears_and_reprojects_to_identical_graph() -> None:
    data = CaseGraphData(
        case_id=_CASE,
        entities=(
            _entity(1, EntityType.WALLET, "0x1", normalized="0x1", confidence=0.5),
            _entity(2, EntityType.VICTIM_ORG, "Acme", normalized="acme", confidence=0.5),
            _entity(3, EntityType.VICTIM_ORG, "Acme", normalized="acme", confidence=0.5),
        ),
        relationships=(_rel(10, 1, 2, RelationshipType.CLAIMED, evidence_id=1, confidence=0.5),),
    )
    backend = InMemoryGraphBackend()
    module = CorrelationGraphModule(StaticGraphSource(data), backend, _CONFIG)
    module.project_case(_CASE)
    before_nodes = backend.fetch_nodes(_CASE)
    before_edges = backend.fetch_edges(_CASE)
    module.rebuild_case(_CASE)
    assert backend.fetch_nodes(_CASE) == before_nodes
    assert backend.fetch_edges(_CASE) == before_edges


def test_rebuild_all_clears_everything_then_reprojects_every_case() -> None:
    case_a = CaseGraphData(
        case_id=1,
        entities=(
            _entity(1, EntityType.WALLET, "0xa", normalized="0xa", confidence=0.5, case_id=1),
        ),
    )
    case_b = CaseGraphData(
        case_id=2,
        entities=(
            _entity(2, EntityType.WALLET, "0xb", normalized="0xb", confidence=0.5, case_id=2),
        ),
    )
    backend = InMemoryGraphBackend()
    module = CorrelationGraphModule(StaticGraphSource(case_a, case_b), backend, _CONFIG)
    plans = module.rebuild_all()
    assert set(plans) == {1, 2}
    assert len(backend.fetch_nodes(1)) == 1 and len(backend.fetch_nodes(2)) == 1
    # Stale nodes are gone after a full rebuild: clearing then re-projecting is a no-net-change.
    module.rebuild_all()
    assert len(backend.fetch_nodes(1)) == 1 and len(backend.fetch_nodes(2)) == 1


def test_clear_case_isolates_cases() -> None:
    case_a = CaseGraphData(
        case_id=1,
        entities=(
            _entity(1, EntityType.WALLET, "0xa", normalized="0xa", confidence=0.5, case_id=1),
        ),
    )
    case_b = CaseGraphData(
        case_id=2,
        entities=(
            _entity(2, EntityType.WALLET, "0xb", normalized="0xb", confidence=0.5, case_id=2),
        ),
    )
    backend = InMemoryGraphBackend()
    module = CorrelationGraphModule(StaticGraphSource(case_a, case_b), backend, _CONFIG)
    module.project_case(1)
    module.project_case(2)
    backend.clear_case(1)
    assert backend.fetch_nodes(1) == []
    assert len(backend.fetch_nodes(2)) == 1, "clearing one case must not touch another"


# === the split is DRIVEN by the injected classification, not hardcoded ======


def test_planner_respects_injected_classification_override() -> None:
    # Flip Wallet to WEAK via an injected classification: the SAME wallet from two sources must
    # now become TWO nodes + a SAME_AS, proving the planner reads the constant, not an inline rule.
    wallet = "0x9999000000000000000000000000000000000000"
    data = CaseGraphData(
        case_id=_CASE,
        entities=(
            _entity(
                1, EntityType.WALLET, wallet, normalized=wallet, source_module="a", confidence=0.5
            ),
            _entity(
                2, EntityType.WALLET, wallet, normalized=wallet, source_module="b", confidence=0.5
            ),
        ),
    )
    flipped = Classification(
        strong_types=STRONG_IDENTITY_TYPES - {EntityType.WALLET},
        weak_types=WEAK_IDENTITY_TYPES | {EntityType.WALLET},
    )
    backend = InMemoryGraphBackend()
    module = CorrelationGraphModule(
        StaticGraphSource(data), backend, _CONFIG, classification=flipped
    )
    module.project_case(_CASE)
    assert len(backend.fetch_nodes(_CASE)) == 2, "Wallet-as-weak must not merge"
    assert len([e for e in backend.fetch_edges(_CASE) if e["rel_type"] == "SAME_AS"]) == 1


def test_classification_rejects_overlapping_sets() -> None:
    with pytest.raises(ValueError, match="both strong and weak"):
        Classification(
            strong_types=frozenset({EntityType.WALLET}),
            weak_types=frozenset({EntityType.WALLET}),
        )


# === rel-type validation (Cypher-injection guard) ===========================


def test_validate_rel_type_accepts_contract_types_including_same_as() -> None:
    assert validate_rel_type("FUNDED") == "FUNDED"
    assert validate_rel_type("SAME_AS") == "SAME_AS"
    assert RelationshipType.SAME_AS.value == "SAME_AS"


def test_validate_rel_type_rejects_unknown_type() -> None:
    with pytest.raises(UnknownRelationshipTypeError, match="not a known contract"):
        validate_rel_type("DROP TABLE evidence")


def test_node_props_json_encode_nested_structures() -> None:
    data = CaseGraphData(
        case_id=_CASE,
        entities=(
            _entity(
                1,
                EntityType.WALLET,
                "0x1",
                normalized="0x1",
                confidence=0.5,
                attributes={"chain": "eth"},
            ),
        ),
    )
    plan = _plan(data)
    props = node_to_props(plan.nodes[0])
    assert json.loads(props["attributes_json"]) == {"chain": "eth"}
    assert isinstance(props["source_modules"], list)


# === config ================================================================


def test_config_rejects_out_of_range_same_as_confidence() -> None:
    with pytest.raises(ValueError, match="within"):
        Neo4jConfig(uri="x", user="u", password="p", same_as_confidence=1.5)


def test_config_from_env_requires_vars(monkeypatch: pytest.MonkeyPatch) -> None:
    for key in ("NEO4J_URI", "NEO4J_USER", "NEO4J_PASSWORD"):
        monkeypatch.delenv(key, raising=False)
    with pytest.raises(ValueError, match="missing required Neo4j"):
        Neo4jConfig.from_env()
    monkeypatch.setenv("NEO4J_URI", "bolt://localhost:7687")
    monkeypatch.setenv("NEO4J_USER", "neo4j")
    monkeypatch.setenv("NEO4J_PASSWORD", "secret")  # pragma: allowlist secret
    config = Neo4jConfig.from_env()
    assert config.uri == "bolt://localhost:7687" and config.user == "neo4j"


# === classification helpers =================================================


def test_is_strong_helper() -> None:
    assert DEFAULT_CLASSIFICATION.is_strong("Wallet") is True
    assert DEFAULT_CLASSIFICATION.is_strong("VictimOrg") is False


def test_classified_but_unplaced_type_defaults_to_weak() -> None:
    # A Classification that omits a known type entirely still resolves it (conservatively) to weak.
    empty = Classification(strong_types=frozenset(), weak_types=frozenset())
    assert empty.identity_class("Wallet") == WEAK


# === evidence back-reference: scalar attribute + missing-endpoint skip ======


def test_evidence_back_reference_reads_scalar_int_attribute() -> None:
    data = CaseGraphData(
        case_id=_CASE,
        entities=(
            _entity(
                1,
                EntityType.DOMAIN,
                "evil.example",
                normalized="evil.example",
                confidence=0.5,
                attributes={"evidence_id": 99},
            ),
        ),
    )
    node = _project(data)[1].fetch_nodes(_CASE)[0]
    assert node["evidence_ids"] == [99]


def test_relationship_to_absent_entity_is_skipped_not_invented() -> None:
    data = CaseGraphData(
        case_id=_CASE,
        entities=(_entity(1, EntityType.WALLET, "0x1", normalized="0x1", confidence=0.5),),
        # target entity 999 does not exist in this case's rows.
        relationships=(_rel(10, 1, 999, RelationshipType.FUNDED, evidence_id=1, confidence=0.5),),
    )
    _module, backend = _project(data)
    assert backend.fetch_edges(_CASE) == [], "an edge to a non-existent node is dropped, not faked"


def test_backend_skips_edge_whose_endpoints_are_not_projected() -> None:
    # Applying a plan whose edge references unknown node keys must not create a dangling edge.
    from modules.correlation.graph import EdgeSpec, GraphPlan

    plan = GraphPlan(
        case_id=_CASE,
        nodes=(),
        edges=(
            EdgeSpec(
                edge_key="rel|1",
                case_id=_CASE,
                rel_type="FUNDED",
                kind="relationship",
                tier="confirmed",
                source_key="missing-a",
                target_key="missing-b",
            ),
        ),
    )
    backend = InMemoryGraphBackend()
    backend.apply_plan(plan)
    assert backend.fetch_edges(_CASE) == []


# === Postgres source mapping (fake session) =================================


def test_postgres_source_maps_rows_to_dtos() -> None:
    from types import SimpleNamespace

    from modules.correlation.graph import PostgresGraphSource

    entity = SimpleNamespace(
        id=1,
        case_id=_CASE,
        entity_type="Wallet",
        value="0xAbc",
        normalized_value="0xabc",
        source_module="analysis.crypto",
        confidence=0.9,
        attributes={"chain": "eth"},
    )
    relationship = SimpleNamespace(
        id=10,
        case_id=_CASE,
        source_entity_id=1,
        target_entity_id=2,
        rel_type="FUNDED",
        source_module="analysis.crypto",
        evidence_id=100,
        confidence=0.9,
    )

    class _ScalarResult:
        def __init__(self, rows):
            self._rows = rows

        def all(self):
            return self._rows

    class _FakeSession:
        def __init__(self, *results):
            self._results = list(results)

        def scalars(self, _stmt):
            return _ScalarResult(self._results.pop(0))

    source = PostgresGraphSource(_FakeSession([entity], [relationship]))  # type: ignore[arg-type]
    data = source.read(_CASE)
    assert data.case_id == _CASE
    assert data.entities[0].entity_id == 1 and data.entities[0].normalized_value == "0xabc"
    assert data.entities[0].attributes == {"chain": "eth"}
    assert data.relationships[0].relationship_id == 10 and data.relationships[0].evidence_id == 100

    ids_source = PostgresGraphSource(_FakeSession([7, 7, 8]))  # type: ignore[arg-type]
    assert ids_source.case_ids() == [7, 8]
