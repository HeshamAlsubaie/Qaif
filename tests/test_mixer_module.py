"""Tests for the mixer/clustering analysis module (modules.analysis.mixer).

The module consumes the crypto engine's output — a serialized subgraph of Wallet
and Transaction entities (and FUNDED edges) — and adds interpretation: address
clustering and mixer detection. No block explorer is involved, so these tests
build subgraph bundles directly and assert on the inferences. Every claim the task
makes has a test that proves it:

* common-input clustering emits CLUSTERED_WITH and does NOT merge the wallets;
* each cluster carries its heuristic, a confidence, and a non-empty limitations note;
* a CoinJoin-shaped input set carries the CoinJoin caveat (and a reduced score);
* mixer detection emits a Finding with method + limitations, never a bare claim;
* no CryptoService entity is created (a label is an annotation, on a Finding);
* a probabilistic relationship without a confidence is rejected by the contract;
* clustering is deterministic and idempotent on the same input.
"""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

from core.contracts import (
    Entity,
    EntityType,
    ForensicModule,
    ModuleRegistry,
    ModuleResult,
    Relationship,
    RelationshipType,
    validate_result,
)
from core.evidence.view import EvidenceView
from modules.analysis.mixer import (
    CryptoSubgraph,
    Heuristic,
    MixerConfig,
    MixerModule,
    build_bundle,
    build_module,
    change_clusters,
    common_input_clusters,
    detect_mixing,
    is_coinjoin,
)
from modules.analysis.mixer.errors import GraphInputError

_TS = datetime(2024, 3, 1, 12, 0, tzinfo=UTC)


# --- subgraph construction helpers -----------------------------------------


def _wallet(value: str, *, confidence: float = 0.5, ts: datetime = _TS) -> Entity:
    return Entity.model_validate(
        {
            "entity_type": EntityType.WALLET,
            "value": value,
            "first_seen": ts,
            "last_seen": ts,
            "source_module": "analysis.crypto",
            "confidence": confidence,
        }
    )


def _tx_entity(
    txid: str,
    inputs: list[str],
    outputs: list[str],
    *,
    chain: str = "bitcoin",
    ts: datetime = _TS,
    output_amounts: list[str] | None = None,
) -> Entity:
    attributes: dict[str, Any] = {
        "chain": chain,
        "amount": "1",
        "input_addresses": inputs,
        "output_addresses": outputs,
    }
    if output_amounts is not None:
        attributes["output_amounts"] = output_amounts
    return Entity.model_validate(
        {
            "entity_type": EntityType.TRANSACTION,
            "value": txid,
            "first_seen": ts,
            "last_seen": ts,
            "source_module": "analysis.crypto",
            "confidence": 0.5,
            "attributes": attributes,
        }
    )


def _evidence(
    tmp_path: Path,
    entities: list[Entity],
    *,
    relationships: list[Relationship] | None = None,
    evidence_type: str = "crypto-graph",
    write: bool = True,
) -> EvidenceView:
    bundle = tmp_path / "subgraph.json"
    if write:
        bundle.write_text(build_bundle(entities, relationships or []), encoding="utf-8")
    return EvidenceView(
        evidence_id="EV-M",
        sha256="a" * 64,
        copy_path=bundle,
        original_filename="subgraph.json",
        evidence_type=evidence_type,
        size_bytes=bundle.stat().st_size if bundle.exists() else 0,
    )


def _clustered(result: ModuleResult) -> list[Relationship]:
    return [
        r for r in result.relationships if r.relationship_type is RelationshipType.CLUSTERED_WITH
    ]


def _module(config: MixerConfig | None = None) -> MixerModule:
    return MixerModule(config or MixerConfig())


# --- common-input clustering: CLUSTERED_WITH, never a merge -----------------


def test_common_input_produces_clustered_with_and_does_not_merge_wallets(tmp_path: Path) -> None:
    entities = [_wallet("A"), _wallet("B"), _wallet("C"), _tx_entity("t1", ["A", "B"], ["C"])]
    # Only common-input on; isolate the assertion from other heuristics.
    config = MixerConfig(enable_change_detection=False, enable_mixer_detection=False)
    result = _module(config).analyze(_evidence(tmp_path, entities), tmp_path)

    edges = _clustered(result)
    assert edges, "co-spent inputs must produce a CLUSTERED_WITH edge"
    edge = edges[0]
    assert {edge.source.value, edge.target.value} == {"A", "B"}
    assert edge.source.value != edge.target.value  # two distinct nodes, not one
    assert edge.evidence_id == "t1"  # grounded in the transaction it was drawn from

    # The wallets are NOT merged: the module emits no entity at all (least of all a
    # combined super-wallet), and the edge references the two originals separately.
    assert result.entities == []
    assert edge.source.normalized_value == "A"
    assert edge.target.normalized_value == "B"


def test_each_cluster_carries_heuristic_confidence_and_limitations(tmp_path: Path) -> None:
    entities = [_wallet("A"), _wallet("B"), _tx_entity("t1", ["A", "B"], ["C"]), _wallet("C")]
    config = MixerConfig(enable_change_detection=False, enable_mixer_detection=False)
    result = _module(config).analyze(_evidence(tmp_path, entities), tmp_path)

    cluster_findings = [f for f in result.findings if "cluster" in f.summary.lower()]
    assert cluster_findings
    finding = cluster_findings[0]
    assert Heuristic.COMMON_INPUT_OWNERSHIP.value in finding.summary  # heuristic named
    assert finding.output_type == "probabilistic"
    assert finding.confidence is not None and 0.0 < finding.confidence <= 1.0
    assert finding.method_description.strip()
    assert finding.limitations.strip()
    # The classic caveat is always present for this heuristic.
    assert "coinjoin" in finding.limitations.lower()


# --- CoinJoin: the edge is SUPPRESSED, not caveated ------------------------


def test_coinjoin_signature_transaction_emits_no_common_input_edge(tmp_path: Path) -> None:
    # 4-in / 4-out: a CoinJoin-shaped transaction. A common-input CLUSTERED_WITH edge
    # here would be KNOWN-FALSE (CoinJoin exists to defeat exactly this heuristic), so
    # it must not be asserted at all — no caveat, no down-weighted edge, no edge.
    ins = ["A", "B", "C", "D"]
    outs = ["W", "X", "Y", "Z"]
    entities = [_wallet(a) for a in [*ins, *outs]] + [_tx_entity("mix", ins, outs)]
    config = MixerConfig(enable_change_detection=False, enable_mixer_detection=False)
    result = _module(config).analyze(_evidence(tmp_path, entities), tmp_path)

    assert _clustered(result) == [], "no CLUSTERED_WITH edge may be drawn from a CoinJoin"
    # And there is no address-cluster finding either (nothing was clustered).
    assert not [f for f in result.findings if "address cluster" in f.summary.lower()]


def test_coinjoin_suppression_is_recorded_as_a_finding(tmp_path: Path) -> None:
    ins = ["A", "B", "C", "D"]
    outs = ["W", "X", "Y", "Z"]
    entities = [_wallet(a) for a in [*ins, *outs]] + [_tx_entity("mix", ins, outs)]
    config = MixerConfig(enable_change_detection=False, enable_mixer_detection=False)
    result = _module(config).analyze(_evidence(tmp_path, entities), tmp_path)

    suppression = [f for f in result.findings if "suppressed" in f.summary.lower()]
    assert suppression, "the deliberate suppression must be logged, not silent"
    finding = suppression[0]
    assert "mix" in finding.summary  # names the transaction
    assert "coinjoin" in finding.summary.lower()
    assert finding.output_type == "probabilistic"
    assert finding.confidence is not None
    assert finding.method_description.strip()  # WHY it was suppressed
    assert finding.limitations.strip()  # and how the suppression itself can mislead
    assert "withheld" in finding.limitations.lower()


def test_normal_multi_input_transaction_still_clusters(tmp_path: Path) -> None:
    # 3-in / 1-out is NOT a CoinJoin signature (fan-out below threshold): the
    # ordinary common-input inference still fires exactly as before.
    ins = ["A", "B", "C"]
    entities = [_wallet(a) for a in [*ins, "OUT"]] + [_tx_entity("t1", ins, ["OUT"])]
    config = MixerConfig(enable_change_detection=False, enable_mixer_detection=False)
    result = _module(config).analyze(_evidence(tmp_path, entities), tmp_path)

    edges = _clustered(result)
    assert {(e.source.value, e.target.value) for e in edges} == {("A", "B"), ("A", "C")}
    assert all(e.confidence == pytest.approx(0.6) for e in edges)  # clean, not penalized
    assert not [f for f in result.findings if "suppressed" in f.summary.lower()]
    assert [f for f in result.findings if "address cluster" in f.summary.lower()]


def test_is_coinjoin_threshold() -> None:
    config = MixerConfig()
    subgraph = CryptoSubgraph(
        [_wallet(a) for a in "ABCDEF"],
        [],
    )
    assert not subgraph.transactions  # no tx entities -> nothing
    # Build TxRecords via the projection to exercise the gate directly.
    many = _project_one(["A", "B", "C"], ["D", "E", "F"])
    few = _project_one(["A", "B"], ["C", "D"])
    assert is_coinjoin(many, config) is True
    assert is_coinjoin(few, config) is False


def _project_one(inputs: list[str], outputs: list[str]) -> Any:
    entities = [_wallet(a) for a in {*inputs, *outputs}]
    entities.append(_tx_entity("tx", inputs, outputs))
    return CryptoSubgraph(entities, []).transactions[0]


# --- mixer detection: a caveated finding, never a bare claim ----------------


def test_mixer_detection_emits_finding_with_method_and_limitations(tmp_path: Path) -> None:
    ins = ["A", "B", "C"]
    outs = ["X", "Y", "Z"]
    entities = [_wallet(a) for a in [*ins, *outs]] + [_tx_entity("mix", ins, outs)]
    result = _module().analyze(_evidence(tmp_path, entities), tmp_path)

    mixing = [f for f in result.findings if "possible mixing" in f.summary.lower()]
    assert mixing, "a many-to-many transaction must raise a possible-mixing finding"
    finding = mixing[0]
    assert finding.output_type == "probabilistic"
    assert finding.confidence is not None
    assert finding.method_description.strip()
    assert finding.limitations.strip()
    # Never a bare "this is a mixer" claim.
    assert "possible mixing" in finding.summary.lower()
    assert "not a determination" in finding.summary.lower()
    for f in result.findings:
        assert "this is a mixer" not in f.summary.lower()


def test_uniform_output_amounts_signal_when_amounts_present(tmp_path: Path) -> None:
    ins = ["A", "B", "C"]
    outs = ["X", "Y", "Z"]
    tx = _tx_entity("mix", ins, outs, output_amounts=["1", "1", "1"])
    entities = [_wallet(a) for a in [*ins, *outs]] + [tx]
    result = _module().analyze(_evidence(tmp_path, entities), tmp_path)
    kinds = " ".join(f.method_description.lower() for f in result.findings)
    assert "denominated-output fingerprint" in kinds  # the uniform-output signal fired
    # And no missing-amounts dependency was declared, since amounts were supplied.
    assert not any("per-output amounts" in e.message for e in result.errors)


def test_missing_per_output_amounts_is_a_declared_dependency(tmp_path: Path) -> None:
    ins = ["A", "B", "C"]
    outs = ["X", "Y", "Z"]
    entities = [_wallet(a) for a in [*ins, *outs]] + [_tx_entity("mix", ins, outs)]
    result = _module().analyze(_evidence(tmp_path, entities), tmp_path)
    dependency = [e for e in result.errors if "output_amounts" in (e.detail or "")]
    assert dependency, "missing per-output amounts must be surfaced as a declared dependency"
    assert dependency[0].module_id == "analysis.mixer"


def test_known_mixer_list_annotates_never_creates_an_entity(tmp_path: Path) -> None:
    config = MixerConfig(known_mixer_addresses=frozenset({"MIXER"}))
    entities = [_wallet("A"), _wallet("MIXER"), _tx_entity("t1", ["A"], ["MIXER"])]
    result = _module(config).analyze(_evidence(tmp_path, entities), tmp_path)
    listed = [f for f in result.findings if "known-mixer-address" in f.summary.lower()]
    assert listed
    assert "metadata, not" in listed[0].limitations.lower()
    # The annotation lives on a Finding — no entity was created for the "mixer".
    assert result.entities == []


# --- no CryptoService entity ------------------------------------------------


def test_no_cryptoservice_entity_is_created(tmp_path: Path) -> None:
    # A service label is an annotation, never an entity (per the §15 decision).
    assert "CryptoService" not in {t.value for t in EntityType}
    config = MixerConfig(known_mixer_addresses=frozenset({"MIXER"}))
    ins = ["A", "B", "MIXER"]
    outs = ["X", "Y", "Z"]
    entities = [_wallet(a) for a in [*ins, *outs]] + [_tx_entity("mix", ins, outs)]
    result = _module(config).analyze(_evidence(tmp_path, entities), tmp_path)
    # The module emits no entities at all; the mixer/service determination is a
    # Finding, so there is no labelled entity anywhere.
    assert result.entities == []
    assert any("possible mixing" in f.summary.lower() for f in result.findings)


# --- probabilistic contract: relationship needs a confidence (R4) -----------


def test_probabilistic_relationship_without_confidence_rejected_by_contract() -> None:
    rel = Relationship.model_validate(
        {
            "source": _wallet("A"),
            "target": _wallet("B"),
            "relationship_type": RelationshipType.CLUSTERED_WITH,
            "timestamp": _TS,
            "source_module": "analysis.mixer",
            "evidence_id": "t1",
        }
    )
    assert rel.confidence is None
    with pytest.raises(ValueError, match="confidence"):
        validate_result(
            "probabilistic", ModuleResult(output_type="probabilistic", relationships=[rel])
        )


def test_every_relationship_and_finding_carries_confidence(tmp_path: Path) -> None:
    entities = [_wallet("A"), _wallet("B"), _wallet("C"), _tx_entity("t1", ["A", "B"], ["C"])]
    result = _module().analyze(_evidence(tmp_path, entities), tmp_path)
    assert result.relationships
    assert all(r.confidence is not None for r in result.relationships)
    assert all(f.confidence is not None for f in result.findings)
    validate_result("probabilistic", result)  # passes


# --- determinism / idempotence ---------------------------------------------


def _signature(result: ModuleResult) -> tuple[Any, ...]:
    rels = sorted(
        (r.relationship_type.value, r.source.value, r.target.value, r.evidence_id, r.confidence)
        for r in result.relationships
    )
    finds = sorted((f.summary, f.confidence, f.limitations) for f in result.findings)
    return (tuple(rels), tuple(finds))


def test_clustering_is_deterministic_and_idempotent(tmp_path: Path) -> None:
    ins = ["D", "A", "C", "B"]  # unsorted on purpose
    entities = [_wallet(a) for a in [*ins, "OUT"]] + [_tx_entity("t1", ins, ["OUT"])]
    module = _module(MixerConfig(enable_mixer_detection=False, enable_change_detection=False))
    first = module.analyze(_evidence(tmp_path, entities), tmp_path)
    second = module.analyze(_evidence(tmp_path, entities), tmp_path)
    assert _signature(first) == _signature(second)
    # Star from the lexicographically smallest input 'A' -> B, C, D (deterministic).
    targets = sorted(e.target.value for e in _clustered(first))
    assert targets == ["B", "C", "D"]
    assert all(e.source.value == "A" for e in _clustered(first))


# --- change-address detection ----------------------------------------------


def test_change_address_detection_links_fresh_output_to_input_cluster(tmp_path: Path) -> None:
    # tx1 spends A to a reused address B plus a single-use fresh change CHG; B is
    # reused because it is spent again in tx2. CHG is inferred as change of A.
    entities = [
        _wallet("A"),
        _wallet("B"),
        _wallet("CHG"),
        _wallet("E"),
        _tx_entity("t1", ["A"], ["B", "CHG"]),
        _tx_entity("t2", ["B"], ["E"]),
    ]
    config = MixerConfig(enable_common_input=False, enable_mixer_detection=False)
    result = _module(config).analyze(_evidence(tmp_path, entities), tmp_path)
    edges = _clustered(result)
    assert edges, "a single-use fresh output must be linked to its input cluster"
    edge = edges[0]
    assert {edge.source.value, edge.target.value} == {"A", "CHG"}
    finding = next(f for f in result.findings if "cluster" in f.summary.lower())
    assert Heuristic.CHANGE_ADDRESS.value in finding.summary
    assert "behavioural" in finding.limitations.lower()


def test_ambiguous_two_output_spend_yields_no_change_inference(tmp_path: Path) -> None:
    # Both outputs are single-use fresh -> too ambiguous to call either change.
    entities = [
        _wallet("A"),
        _wallet("P"),
        _wallet("Q"),
        _tx_entity("t1", ["A"], ["P", "Q"]),
    ]
    config = MixerConfig(enable_common_input=False, enable_mixer_detection=False)
    result = _module(config).analyze(_evidence(tmp_path, entities), tmp_path)
    assert _clustered(result) == []


# --- heuristics individually toggleable ------------------------------------


def test_heuristics_are_individually_toggleable(tmp_path: Path) -> None:
    ins = ["A", "B", "C"]
    outs = ["X", "Y", "Z"]
    entities = [_wallet(a) for a in [*ins, *outs]] + [_tx_entity("mix", ins, outs)]
    ev = _evidence(tmp_path, entities)

    all_off = MixerConfig(
        enable_common_input=False,
        enable_change_detection=False,
        enable_mixer_detection=False,
    )
    result = _module(all_off).analyze(ev, tmp_path)
    assert result.relationships == []
    assert result.findings == []

    only_mixer = MixerConfig(enable_common_input=False, enable_change_detection=False)
    result = _module(only_mixer).analyze(ev, tmp_path)
    assert result.relationships == []  # clustering off
    assert any("possible mixing" in f.summary.lower() for f in result.findings)  # detection on


# --- declared dependency: unresolved participants --------------------------


def test_unresolved_participant_addresses_are_declared(tmp_path: Path) -> None:
    # 'GHOST' is named as a co-input but has no Wallet node in the subgraph.
    entities = [
        _wallet("A"),
        _wallet("B"),
        _tx_entity("t1", ["A", "B", "GHOST"], ["C"]),
        _wallet("C"),
    ]
    config = MixerConfig(enable_change_detection=False, enable_mixer_detection=False)
    result = _module(config).analyze(_evidence(tmp_path, entities), tmp_path)
    coverage = [e for e in result.errors if "GHOST" in (e.detail or "")]
    assert coverage, "a participant without a node must be a declared dependency"
    # A and B (which do have nodes) are still clustered.
    edges = _clustered(result)
    assert edges and {edges[0].source.value, edges[0].target.value} == {"A", "B"}


# --- bundle parsing & gating ------------------------------------------------


def test_missing_bundle_raises(tmp_path: Path) -> None:
    ev = _evidence(tmp_path, [], write=False)
    with pytest.raises(GraphInputError, match="missing"):
        _module().analyze(ev, tmp_path)


def test_empty_bundle_raises(tmp_path: Path) -> None:
    bundle = tmp_path / "subgraph.json"
    bundle.write_text("   ", encoding="utf-8")
    ev = EvidenceView("EV", "a" * 64, bundle, "subgraph.json", "crypto-graph", 3)
    with pytest.raises(GraphInputError, match="empty"):
        _module().analyze(ev, tmp_path)


def test_non_json_bundle_raises(tmp_path: Path) -> None:
    bundle = tmp_path / "subgraph.json"
    bundle.write_text("not json {", encoding="utf-8")
    ev = EvidenceView("EV", "a" * 64, bundle, "subgraph.json", "crypto-graph", 10)
    with pytest.raises(GraphInputError, match="not valid JSON"):
        _module().analyze(ev, tmp_path)


def test_bundle_without_entities_raises(tmp_path: Path) -> None:
    bundle = tmp_path / "subgraph.json"
    bundle.write_text('{"relationships": []}', encoding="utf-8")
    ev = EvidenceView("EV", "a" * 64, bundle, "subgraph.json", "crypto-graph", 20)
    with pytest.raises(GraphInputError, match="no entities"):
        _module().analyze(ev, tmp_path)


def test_bundle_with_non_object_root_raises(tmp_path: Path) -> None:
    bundle = tmp_path / "subgraph.json"
    bundle.write_text("[1, 2, 3]", encoding="utf-8")
    ev = EvidenceView("EV", "a" * 64, bundle, "subgraph.json", "crypto-graph", 9)
    with pytest.raises(GraphInputError, match="JSON object"):
        CryptoSubgraph.from_bundle(bundle)
    assert ev.evidence_type == "crypto-graph"


def test_bundle_roundtrips_through_build_bundle(tmp_path: Path) -> None:
    entities = [_wallet("A"), _wallet("B"), _tx_entity("t1", ["A", "B"], ["C"]), _wallet("C")]
    bundle = tmp_path / "b.json"
    bundle.write_text(build_bundle(entities, []), encoding="utf-8")
    subgraph = CryptoSubgraph.from_bundle(bundle)
    assert len(subgraph.transactions) == 1
    assert subgraph.transactions[0].inputs == ("A", "B")
    assert subgraph.has_wallet("A") and subgraph.wallet("A").value == "A"


def test_supports_gates_on_graph_type(tmp_path: Path) -> None:
    module = _module()
    assert module.supports(_evidence(tmp_path, [_wallet("A")], evidence_type="crypto-graph"))
    assert module.supports(_evidence(tmp_path, [_wallet("A")], evidence_type="crypto-subgraph"))
    # Not a raw evidence file, and not the crypto engine's own reference types.
    assert not module.supports(_evidence(tmp_path, [_wallet("A")], evidence_type="crypto"))
    assert not module.supports(_evidence(tmp_path, [_wallet("A")], evidence_type="pcap"))
    assert not module.supports(_evidence(tmp_path, [_wallet("A")], evidence_type="wallet-address"))


def test_no_entities_or_artifacts_are_emitted(tmp_path: Path) -> None:
    entities = [_wallet("A"), _wallet("B"), _wallet("C"), _tx_entity("t1", ["A", "B"], ["C"])]
    result = _module().analyze(_evidence(tmp_path, entities), tmp_path)
    assert result.entities == []  # emits NO new chain data
    assert result.artifacts == []


# --- output-amount parsing edge cases --------------------------------------


def test_non_string_output_amounts_are_ignored(tmp_path: Path) -> None:
    ins = ["A", "B", "C"]
    outs = ["X", "Y", "Z"]
    tx = _tx_entity("mix", ins, outs)
    # Inject a malformed output_amounts (a dict) — must be treated as absent, not crash.
    bad = dict(tx.attributes)
    bad["output_amounts"] = {"not": "a list"}
    tx = tx.model_copy(update={"attributes": bad})
    entities = [_wallet(a) for a in [*ins, *outs]] + [tx]
    result = _module().analyze(_evidence(tmp_path, entities), tmp_path)
    # Falls back to "amounts unavailable" (declared), no uniform signal claimed.
    assert any("output_amounts" in (e.detail or "") for e in result.errors)


# --- conformance, config, factory ------------------------------------------


def test_module_conformance_and_registration() -> None:
    module = _module()
    assert isinstance(module, ForensicModule)
    assert module.module_id == "analysis.mixer"
    assert module.module_version
    assert module.output_type == "probabilistic"
    registry = ModuleRegistry()
    registry.register(module)
    assert "analysis.mixer" in registry


def test_build_module_factory(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("MIXER_KNOWN_ADDRESSES_FILE", raising=False)
    module = build_module()
    assert module.module_id == "analysis.mixer"
    assert module.output_type == "probabilistic"


def test_config_from_env_loads_known_list(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    listing = tmp_path / "mixers.txt"
    listing.write_text("# a comment\nMIXER1\n\n0x" + "AB" * 20 + "\n", encoding="utf-8")
    monkeypatch.setenv("MIXER_KNOWN_ADDRESSES_FILE", str(listing))
    monkeypatch.setenv("MIXER_ENABLE_CHANGE_DETECTION", "no")
    monkeypatch.setenv("MIXER_COMMON_INPUT_CONFIDENCE", "0.75")
    config = MixerConfig.from_env()
    assert "MIXER1" in config.known_mixer_addresses  # comment/blank skipped, address kept
    assert config.enable_change_detection is False
    assert config.common_input_confidence == pytest.approx(0.75)


def test_config_rejects_incoherent_values() -> None:
    with pytest.raises(ValueError, match="within"):
        MixerConfig(common_input_confidence=1.5)
    with pytest.raises(ValueError, match="coinjoin_min_inputs"):
        MixerConfig(coinjoin_min_inputs=1)
    with pytest.raises(ValueError, match="coinjoin_min_outputs"):
        MixerConfig(coinjoin_min_outputs=1)
    with pytest.raises(ValueError, match="uniform_output_min_count"):
        MixerConfig(uniform_output_min_count=1)


# --- pure-function coverage of the heuristics -------------------------------


def test_common_input_clusters_transitively_via_union_find(tmp_path: Path) -> None:
    # t1 links A-B, t2 links B-C => one transitive cluster {A,B,C}, evidenced by both.
    entities = [
        _wallet("A"),
        _wallet("B"),
        _wallet("C"),
        _wallet("O"),
        _tx_entity("t1", ["A", "B"], ["O"]),
        _tx_entity("t2", ["B", "C"], ["O"]),
    ]
    subgraph = CryptoSubgraph.from_bundle(_evidence(tmp_path, entities).copy_path)
    result = common_input_clusters(subgraph, MixerConfig())
    assert len(result.groups) == 1
    assert result.groups[0].members == ("A", "B", "C")
    assert set(result.groups[0].txids) == {"t1", "t2"}


def test_change_clusters_returns_nothing_without_qualifying_tx(tmp_path: Path) -> None:
    entities = [_wallet("A"), _wallet("B"), _tx_entity("t1", ["A", "B"], ["C"]), _wallet("C")]
    subgraph = CryptoSubgraph.from_bundle(_evidence(tmp_path, entities).copy_path)
    assert change_clusters(subgraph, MixerConfig()).edges == ()


def test_detect_mixing_clean_transaction_yields_no_signal(tmp_path: Path) -> None:
    entities = [_wallet("A"), _wallet("B"), _tx_entity("t1", ["A"], ["B"]), _wallet("C")]
    subgraph = CryptoSubgraph.from_bundle(_evidence(tmp_path, entities).copy_path)
    detection = detect_mixing(subgraph, MixerConfig())
    assert detection.signals == ()
    assert detection.amounts_unavailable is False


def test_present_but_non_uniform_amounts_raise_no_uniform_signal(tmp_path: Path) -> None:
    ins = ["A", "B", "C"]
    outs = ["X", "Y", "Z"]
    tx = _tx_entity("mix", ins, outs, output_amounts=["1", "2", "3"])
    entities = [_wallet(a) for a in [*ins, *outs]] + [tx]
    subgraph = CryptoSubgraph.from_bundle(_evidence(tmp_path, entities).copy_path)
    detection = detect_mixing(subgraph, MixerConfig())
    kinds = {s.kind.value for s in detection.signals}
    assert "structural-many-to-many" in kinds
    assert "uniform-output-amounts" not in kinds  # amounts present but not uniform
    assert detection.amounts_unavailable is False  # amounts WERE provided, just not uniform


# --- malformed-attribute robustness (forensic parsing must not crash) -------


def test_malformed_transaction_attributes_are_tolerated(tmp_path: Path) -> None:
    tx = _tx_entity("t1", ["A", "B"], ["C"])
    mangled = dict(tx.attributes)
    mangled["input_addresses"] = "not-a-list"  # scalar, not a list
    mangled["output_addresses"] = ["C", "", 123, None]  # empty / non-string entries
    tx = tx.model_copy(update={"attributes": mangled})
    entities = [_wallet("A"), _wallet("B"), _wallet("C"), tx]
    subgraph = CryptoSubgraph.from_bundle(_evidence(tmp_path, entities).copy_path)
    record = subgraph.transactions[0]
    assert record.inputs == ()  # a non-list input attribute yields no input nodes
    assert record.outputs == ("C",)  # empty/non-string outputs dropped, "C" kept
    assert not subgraph.has_wallet("ZZZ")


def test_non_numeric_output_amounts_are_treated_as_absent(tmp_path: Path) -> None:
    tx = _tx_entity("mix", ["A", "B", "C"], ["X", "Y", "Z"])
    mangled = dict(tx.attributes)
    mangled["output_amounts"] = ["1", None, "1"]  # a non-str/num element
    tx = tx.model_copy(update={"attributes": mangled})
    entities = [_wallet(a) for a in ["A", "B", "C", "X", "Y", "Z"]] + [tx]
    subgraph = CryptoSubgraph.from_bundle(_evidence(tmp_path, entities).copy_path)
    assert subgraph.transactions[0].output_amounts is None  # malformed -> absent


def test_entities_field_must_be_a_list(tmp_path: Path) -> None:
    bundle = tmp_path / "b.json"
    bundle.write_text('{"entities": "nope"}', encoding="utf-8")
    with pytest.raises(GraphInputError, match="must be a list"):
        CryptoSubgraph.from_bundle(bundle)


def test_relationships_field_must_be_a_list(tmp_path: Path) -> None:
    bundle = tmp_path / "b.json"
    bundle.write_text('{"entities": [], "relationships": "nope"}', encoding="utf-8")
    with pytest.raises(GraphInputError, match="relationships"):
        CryptoSubgraph.from_bundle(bundle)
