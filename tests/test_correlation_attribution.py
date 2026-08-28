"""Tests for the attribution engine (modules.correlation.attribution).

The inference engine is pure, so these run in memory over synthetic graph + timeline views. Each
claim the task makes has a test:

* two entities sharing a strong-identity entity -> a correlation naming that signal;
* a SINGLE signal -> LOW confidence, flagged single-signal/weak (not high);
* TWO independent signals agreeing -> higher confidence than either alone;
* signals derived from the SAME fact -> counted ONCE (confidence not inflated);
* timeline indeterminate-order pairs used as co-occurrence, NOT sequence;
* every correlation edge is tier=probabilistic; a confirmed-only query returns ZERO of this
  module's edges (R4);
* no correlation without its signals + facts + confidence (nothing unexplained);
* edges carry the awaits-human-review marker (R6); no confirmed / auto-promote code path;
* idempotent: re-run yields no duplicate correlation edges.

Integration tests (``@pytest.mark.integration``) run against real Neo4j + Postgres; co-located.
"""

from __future__ import annotations

import pytest

from modules.correlation.attribution import (
    SIGNAL_CO_OCCURRENCE,
    SIGNAL_SAME_AS,
    SIGNAL_SHARED_ENTITY,
    SIGNAL_TIMELINE_PROXIMITY,
    AttributionConfig,
    CorrelationAttributionModule,
    GraphEdgeView,
    GraphNodeView,
    GraphView,
    Signal,
    TimelineCooccurrence,
    TimelineEventView,
    TimelineView,
    attribute,
    build_correlation_edges,
    independent_signal_count,
)
from modules.correlation.graph import GraphPlan, InMemoryGraphBackend, NodeSpec
from modules.correlation.timeline import StaticTimelineSource

_CASE = 5
_CONFIG = AttributionConfig()


# --- builders --------------------------------------------------------------


def _node(
    key: str,
    *,
    etype: str = "VictimOrg",
    ident: str = "weak",
    value: str = "v",
    pg: tuple[int, ...] = (),
    evidence: tuple[int, ...] = (),
) -> GraphNodeView:
    return GraphNodeView(
        key=key,
        entity_type=etype,
        identity_class=ident,
        tier="probabilistic",
        value=value,
        normalized_value=value.lower(),
        pg_entity_ids=pg,
        evidence_ids=evidence,
    )


def _edge(
    edge_key: str,
    src: str,
    tgt: str,
    *,
    rel: str = "FUNDED",
    kind: str = "relationship",
    tier: str = "confirmed",
    evidence: int | None = None,
    rel_id: int | None = None,
) -> GraphEdgeView:
    return GraphEdgeView(
        edge_key=edge_key,
        rel_type=rel,
        kind=kind,
        tier=tier,
        source_key=src,
        target_key=tgt,
        evidence_id=evidence,
        pg_relationship_id=rel_id,
    )


def _corr_for(
    graph: GraphView, timeline: TimelineView | None = None, config: AttributionConfig = _CONFIG
):
    return attribute(graph, timeline or TimelineView(_CASE), config)


# === shared strong-identity entity -> a correlation naming that signal ======


def test_two_entities_sharing_a_strong_entity_correlate() -> None:
    # X and Y both linked (via relationships) to a shared STRONG wallet Z.
    graph = GraphView(
        _CASE,
        nodes=(
            _node("Z", etype="Wallet", ident="strong", value="0xZ", pg=(9,)),
            _node("X", value="Acme", pg=(10,)),
            _node("Y", value="Globex", pg=(11,)),
        ),
        edges=(
            _edge("e1", "X", "Z", evidence=100, rel_id=1),
            _edge("e2", "Y", "Z", evidence=101, rel_id=2),
        ),
    )
    result = _corr_for(graph)
    assert len(result.correlations) == 1
    corr = result.correlations[0]
    assert {corr.source_key, corr.target_key} == {"X", "Y"}
    assert any(s.kind == SIGNAL_SHARED_ENTITY for s in corr.signals)
    # The signal names the concrete shared entity (explainable).
    shared = next(s for s in corr.signals if s.kind == SIGNAL_SHARED_ENTITY)
    assert any("0xZ" in fact for fact in shared.facts)


# === single signal -> LOW confidence, flagged single-signal =================


def test_single_signal_is_low_confidence_and_flagged_weak() -> None:
    graph = GraphView(
        _CASE,
        nodes=(
            _node("Z", etype="Wallet", ident="strong", value="0xZ", pg=(9,)),
            _node("X", value="Acme", pg=(10,)),
            _node("Y", value="Globex", pg=(11,)),
        ),
        edges=(_edge("e1", "X", "Z", evidence=100), _edge("e2", "Y", "Z", evidence=101)),
    )
    corr = _corr_for(graph).correlations[0]
    assert corr.independent_signal_count == 1
    assert corr.single_signal is True
    assert corr.confidence == pytest.approx(_CONFIG.single_signal_confidence)  # 0.3, LOW
    # Explicitly NOT high: a lone signal is never asserted as strong.
    assert corr.confidence < 0.5
    finding = _corr_for(graph).findings[0]
    assert "single-signal" in finding.summary.lower() or "weak" in finding.summary.lower()


# === two INDEPENDENT signals -> higher than either alone ====================


def test_two_independent_signals_raise_confidence() -> None:
    # Signal 1: shared strong wallet (evidence 100/101). Signal 2: timeline co-occurrence from
    # DIFFERENT events/evidence (200) -> independent -> convergence.
    graph = GraphView(
        _CASE,
        nodes=(
            _node("Z", etype="Wallet", ident="strong", value="0xZ", pg=(9,)),
            _node("X", value="Acme", pg=(10,)),
            _node("Y", value="Globex", pg=(11,)),
        ),
        edges=(
            _edge("e1", "X", "Z", evidence=100, rel_id=1),
            _edge("e2", "Y", "Z", evidence=101, rel_id=2),
            # A separate relationship carrying evidence 200 (distinct fact) for the timeline event.
            _edge("e3", "X", "Y", tier="probabilistic", evidence=200, rel_id=3),
        ),
    )
    timeline = TimelineView(
        _CASE,
        events=(
            TimelineEventView("relationship#7", (10,), "relationship", 7),
            TimelineEventView("relationship#8", (11,), "relationship", 8),
        ),
        cooccurrences=(
            TimelineCooccurrence("precision_overlap", ("relationship#7", "relationship#8")),
        ),
    )
    corr = _corr_for(graph, timeline).correlations[0]
    assert corr.independent_signal_count >= 2
    assert (
        corr.confidence > _CONFIG.single_signal_confidence
    )  # converged -> higher than a lone signal
    kinds = {s.kind for s in corr.signals}
    assert SIGNAL_SHARED_ENTITY in kinds and SIGNAL_TIMELINE_PROXIMITY in kinds


# === same fact seen twice -> counted ONCE (no inflation) ====================


def test_signals_from_the_same_fact_are_counted_once() -> None:
    # X and Y share strong wallet Z whose BOTH connecting edges cite evidence 100, AND X,Y both
    # carry evidence 100 (co_occurrence). "shared wallet" and "co-occur in that evidence" are the
    # SAME underlying fact (evidence:100) -> must collapse to ONE independent signal.
    graph = GraphView(
        _CASE,
        nodes=(
            _node("Z", etype="Wallet", ident="strong", value="0xZ", pg=(9,)),
            _node("X", value="Acme", pg=(10,), evidence=(100,)),
            _node("Y", value="Globex", pg=(11,), evidence=(100,)),
        ),
        edges=(_edge("e1", "X", "Z", evidence=100), _edge("e2", "Y", "Z", evidence=100)),
    )
    corr = _corr_for(graph).correlations[0]
    kinds = {s.kind for s in corr.signals}
    assert SIGNAL_SHARED_ENTITY in kinds and SIGNAL_CO_OCCURRENCE in kinds  # two raw signals...
    assert corr.independent_signal_count == 1  # ...but ONE independent fact (evidence:100)
    assert corr.confidence == pytest.approx(
        _CONFIG.single_signal_confidence
    )  # NOT inflated to 0.55
    assert corr.single_signal is True


def test_independent_count_helper_collapses_shared_grounding() -> None:
    shared = [
        Signal("a", "d", ("f",), frozenset({"evidence:1"})),
        Signal("b", "d", ("f",), frozenset({"evidence:1"})),  # same fact -> collapses
    ]
    distinct = [
        Signal("a", "d", ("f",), frozenset({"evidence:1"})),
        Signal("b", "d", ("f",), frozenset({"evidence:2"})),  # different fact -> independent
    ]
    assert independent_signal_count(shared) == 1
    assert independent_signal_count(distinct) == 2
    assert independent_signal_count([]) == 0


# === SAME_AS proximity is its own (independent) signal ======================


def test_same_as_proximity_is_a_signal() -> None:
    graph = GraphView(
        _CASE,
        nodes=(_node("X", value="Acme", pg=(10,)), _node("Y", value="Acme", pg=(11,))),
        edges=(_edge("sa", "X", "Y", rel="SAME_AS", kind="same_as", tier="probabilistic"),),
    )
    corr = _corr_for(graph).correlations[0]
    assert any(s.kind == SIGNAL_SAME_AS for s in corr.signals)


# === timeline indeterminate pairs are co-occurrence, NOT sequence ===========


def test_timeline_indeterminate_pair_is_co_occurrence_not_sequence() -> None:
    graph = GraphView(
        _CASE,
        nodes=(_node("X", value="Acme", pg=(10,)), _node("Y", value="Globex", pg=(11,))),
        edges=(),
    )
    timeline = TimelineView(
        _CASE,
        events=(
            TimelineEventView("entity.first_seen#10", (10,), "entity.first_seen", 10),
            TimelineEventView("entity.first_seen#11", (11,), "entity.first_seen", 11),
        ),
        # precision_overlap = 4.2's "relative order indeterminate" — co-occurrence, not a sequence.
        cooccurrences=(
            TimelineCooccurrence(
                "precision_overlap", ("entity.first_seen#10", "entity.first_seen#11")
            ),
        ),
    )
    corr = _corr_for(graph, timeline).correlations[0]
    signal = next(s for s in corr.signals if s.kind == SIGNAL_TIMELINE_PROXIMITY)
    # The signal explicitly says co-occurrence + indeterminate, and DISCLAIMS a sequence — it never
    # asserts an order (no "before"/"after"/"precedes"), only that the events co-occur.
    text = (signal.description + " " + " ".join(signal.facts)).lower()
    assert "co-occurrence" in text and "indeterminate" in text
    assert "no sequence inferred" in text or "not sequence" in text  # explicit disclaimer
    for ordering_word in ("before", "after", "precedes", "followed by", "then "):
        assert ordering_word not in text, (
            f"a co-occurrence signal must not assert order ({ordering_word})"
        )


# === no correlation without signals + facts + confidence ====================


def test_every_correlation_has_signals_facts_and_confidence() -> None:
    graph = GraphView(
        _CASE,
        nodes=(
            _node("Z", etype="Wallet", ident="strong", value="0xZ", pg=(9,)),
            _node("X", value="Acme", pg=(10,)),
            _node("Y", value="Globex", pg=(11,)),
        ),
        edges=(_edge("e1", "X", "Z", evidence=100), _edge("e2", "Y", "Z", evidence=101)),
    )
    result = _corr_for(graph)
    assert result.correlations and result.findings
    for corr in result.correlations:
        assert corr.signals, "no unexplained correlation — it must name its signals"
        assert all(s.facts for s in corr.signals), "each signal states the concrete facts behind it"
        assert 0.0 <= corr.confidence <= 1.0
    for finding in result.findings:
        assert finding.method_description.strip() and finding.limitations.strip()


def test_pair_already_confirmed_is_not_re_correlated() -> None:
    # X and Y are ALREADY joined by a confirmed relationship -> not this module's job to correlate.
    graph = GraphView(
        _CASE,
        nodes=(
            _node("X", value="Acme", pg=(10,), evidence=(100,)),
            _node("Y", value="Globex", pg=(11,), evidence=(100,)),
        ),
        edges=(_edge("e1", "X", "Y", tier="confirmed", evidence=100),),
    )
    assert _corr_for(graph).correlations == ()


# === R4/R6: probabilistic-only, awaits review, no confirmed output ==========


def test_correlation_findings_are_always_probabilistic() -> None:
    graph = GraphView(
        _CASE,
        nodes=(
            _node("Z", etype="Wallet", ident="strong", value="0xZ", pg=(9,)),
            _node("X", value="Acme", pg=(10,)),
            _node("Y", value="Globex", pg=(11,)),
        ),
        edges=(_edge("e1", "X", "Z", evidence=100), _edge("e2", "Y", "Z", evidence=101)),
    )
    result = _corr_for(graph)
    assert all(f.output_type == "probabilistic" for f in result.findings)
    assert all(f.awaits_human_review and f.machine_inferred for f in result.findings)


def test_correlation_finding_rejects_confirmed_output() -> None:
    from modules.correlation.attribution.models import Correlation, CorrelationFinding

    corr = Correlation(_CASE, "X", "Y", "a", "b", (10,), (11,), (), 1, True, 0.3, "k")
    with pytest.raises(ValueError, match="ALWAYS probabilistic"):
        CorrelationFinding("correlation", "confirmed", "s", "m", "l", 0.3, corr)
    # R6: a correlation must be machine-inferred AND await human review — no auto-promotion path.
    with pytest.raises(ValueError, match="awaits human review"):
        CorrelationFinding(
            "correlation", "probabilistic", "s", "m", "l", 0.3, corr, awaits_human_review=False
        )
    # A probabilistic finding still needs its reasoning + an in-range confidence (R4).
    with pytest.raises(ValueError, match="method_description and limitations"):
        CorrelationFinding("correlation", "probabilistic", "s", "", "l", 0.3, corr)
    with pytest.raises(ValueError, match="confidence in"):
        CorrelationFinding("correlation", "probabilistic", "s", "m", "l", 1.5, corr)


def test_correlation_edges_are_probabilistic_and_marked_awaiting_review() -> None:
    graph = GraphView(
        _CASE,
        nodes=(
            _node("Z", etype="Wallet", ident="strong", value="0xZ", pg=(9,)),
            _node("X", value="Acme", pg=(10,)),
            _node("Y", value="Globex", pg=(11,)),
        ),
        edges=(_edge("e1", "X", "Z", evidence=100), _edge("e2", "Y", "Z", evidence=101)),
    )
    edges = build_correlation_edges(_corr_for(graph).findings)
    assert edges
    for edge in edges:
        assert edge.tier == "probabilistic"  # NEVER confirmed
        assert edge.rel_type == "CORRELATED_WITH" and edge.kind == "correlation"
        assert edge.source_module == "correlation.attribution"
        assert "awaits human review" in edge.method_description.lower()  # R6 marker on the edge
        assert edge.confidence is not None


# === module wiring: writes probabilistic edges, confirmed-only excludes them =


def _seed_graph_backend() -> tuple[InMemoryGraphBackend, GraphPlan]:
    """Project a small 4.1 graph (a shared strong wallet linking two orgs) into a backend."""

    def node(key, etype, ident, value, pg, evidence):
        return NodeSpec(
            key=key,
            case_id=_CASE,
            entity_type=etype,
            identity_class=ident,
            tier="probabilistic",
            value=value,
            normalized_value=value.lower(),
            confidence=0.5,
            source_modules=("m",),
            pg_entity_ids=pg,
            evidence_ids=evidence,
            provenance=(),
        )

    from modules.correlation.graph import EdgeSpec as GEdge

    plan = GraphPlan(
        case_id=_CASE,
        nodes=(
            node("Z", "Wallet", "strong", "0xZ", (9,), (100,)),
            node("X", "VictimOrg", "weak", "Acme", (10,), (100,)),
            node("Y", "VictimOrg", "weak", "Globex", (11,), (101,)),
        ),
        edges=(
            GEdge(
                "e1",
                _CASE,
                "FUNDED",
                "relationship",
                "probabilistic",
                "X",
                "Z",
                evidence_id=100,
                pg_relationship_id=1,
            ),
            GEdge(
                "e2",
                _CASE,
                "FUNDED",
                "relationship",
                "probabilistic",
                "Y",
                "Z",
                evidence_id=101,
                pg_relationship_id=2,
            ),
        ),
    )
    backend = InMemoryGraphBackend()
    backend.ensure_schema()
    backend.apply_plan(plan)
    return backend, plan


def test_module_writes_probabilistic_edges_excluded_by_confirmed_query() -> None:
    backend, _ = _seed_graph_backend()
    module = CorrelationAttributionModule(backend, StaticTimelineSource(), _CONFIG)
    result = module.attribute_case(_CASE)
    assert result.correlations, "a correlation was inferred"

    correlation_edges = [
        e for e in backend.fetch_edges(_CASE) if e["rel_type"] == "CORRELATED_WITH"
    ]
    assert correlation_edges, "a CORRELATED_WITH edge was written into the graph"
    assert all(e["tier"] == "probabilistic" for e in correlation_edges)
    # R4: a confirmed-only query returns ZERO edges from this module.
    confirmed_edges = backend.fetch_edges(_CASE, tier="confirmed")
    assert [e for e in confirmed_edges if e["rel_type"] == "CORRELATED_WITH"] == []


def test_module_is_idempotent_no_duplicate_correlation_edges() -> None:
    backend, _ = _seed_graph_backend()
    module = CorrelationAttributionModule(backend, StaticTimelineSource(), _CONFIG)
    module.attribute_case(_CASE)
    count_1 = len([e for e in backend.fetch_edges(_CASE) if e["rel_type"] == "CORRELATED_WITH"])
    module.attribute_case(_CASE)  # re-run
    count_2 = len([e for e in backend.fetch_edges(_CASE) if e["rel_type"] == "CORRELATED_WITH"])
    assert count_1 == count_2 and count_1 >= 1  # MERGE on stable key -> no duplicates


def test_module_does_not_correlate_on_its_own_prior_edges() -> None:
    # After a first run writes a CORRELATED_WITH edge, a second run must not treat that edge as a
    # structural signal (no feedback loop). The correlation set stays stable.
    backend, _ = _seed_graph_backend()
    module = CorrelationAttributionModule(backend, StaticTimelineSource(), _CONFIG)
    first = module.attribute_case(_CASE)
    second = module.attribute_case(_CASE)
    assert {c.edge_key for c in first.correlations} == {c.edge_key for c in second.correlations}


# === config ================================================================


def test_config_convergence_curve_and_ceiling() -> None:
    config = AttributionConfig(
        single_signal_confidence=0.3, convergence_step=0.25, max_confidence=0.85
    )
    assert config.confidence_for(1) == pytest.approx(0.3)
    assert config.confidence_for(2) == pytest.approx(0.55)
    assert config.confidence_for(3) == pytest.approx(0.80)
    assert config.confidence_for(10) == pytest.approx(0.85)  # capped below certainty
    assert config.confidence_for(0) == 0.0


def test_config_rejects_certainty_and_bad_values() -> None:
    with pytest.raises(ValueError, match="never a confirmed fact"):
        AttributionConfig(max_confidence=1.0)
    with pytest.raises(ValueError, match="within"):
        AttributionConfig(single_signal_confidence=1.5)
    with pytest.raises(ValueError, match="max_cooccurrence_group"):
        AttributionConfig(max_cooccurrence_group=1)
    with pytest.raises(ValueError, match="<= max_confidence"):
        AttributionConfig(single_signal_confidence=0.9, max_confidence=0.5)


def test_timeline_cooccurrence_with_unknown_or_malformed_events_is_ignored() -> None:
    graph = GraphView(_CASE, nodes=(_node("X", pg=(10,)), _node("Y", pg=(11,))), edges=())
    timeline = TimelineView(
        _CASE,
        events=(TimelineEventView("e#10", (10,), "entity.first_seen", 10),),
        cooccurrences=(
            TimelineCooccurrence("tie", ("e#10", "missing#99")),  # one event unknown -> ignored
            TimelineCooccurrence("tie", ("e#10",)),  # malformed (not a pair) -> ignored
        ),
    )
    assert _corr_for(graph, timeline).correlations == ()


def test_config_from_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("ATTRIBUTION_CONVERGENCE_STEP", "0.2")
    monkeypatch.setenv("ATTRIBUTION_MAX_CONFIDENCE", "0.9")
    config = AttributionConfig.from_env()
    assert config.convergence_step == pytest.approx(0.2)
    assert config.confidence_for(2) == pytest.approx(0.5)


def test_hub_evidence_is_suppressed_not_a_clique() -> None:
    # One evidence referenced by many nodes is a HUB, not a co-occurrence: no pairwise clique.
    config = AttributionConfig(max_cooccurrence_group=3)
    nodes = tuple(_node(f"n{i}", value=f"v{i}", pg=(i,), evidence=(500,)) for i in range(5))
    graph = GraphView(_CASE, nodes=nodes, edges=())
    result = attribute(graph, TimelineView(_CASE), config)
    assert result.correlations == (), "a 5-node hub evidence must not fabricate 10 correlations"
