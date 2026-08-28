"""The correlation source: Null (empty) by default, and a read-only attribution-backed source."""

from __future__ import annotations

from modules.api.correlations import (
    AttributionCorrelationSource,
    CorrelationSource,
    NullCorrelationSource,
)
from modules.correlation.graph import EdgeSpec, GraphPlan, InMemoryGraphBackend, NodeSpec
from modules.correlation.timeline import StaticTimelineSource

_CASE = 7


def _node(key, etype, ident, value, pg, evidence):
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


def _seed_backend() -> InMemoryGraphBackend:
    """Two orgs linked by a shared strong wallet — a shared_entity correlation."""
    plan = GraphPlan(
        case_id=_CASE,
        nodes=(
            _node("Z", "Wallet", "strong", "0xZ", (9,), (100,)),
            _node("X", "VictimOrg", "weak", "Acme", (10,), (100,)),
            _node("Y", "VictimOrg", "weak", "Globex", (11,), (101,)),
        ),
        edges=(
            EdgeSpec(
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
            EdgeSpec(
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
    return backend


def test_null_source_is_a_correlation_source_and_returns_empty() -> None:
    src = NullCorrelationSource()
    assert isinstance(src, CorrelationSource)
    assert src.read(_CASE) == ()
    assert "None are available" in src.description


def test_attribution_source_reads_correlations_read_only() -> None:
    backend = _seed_backend()
    edges_before = backend.fetch_edges(_CASE)
    src = AttributionCorrelationSource(backend, StaticTimelineSource())
    assert isinstance(src, CorrelationSource)

    views = src.read(_CASE)
    assert views, "a probable link between the two orgs was inferred"
    view = next(v for v in views if {v.source_key, v.target_key} == {"X", "Y"})
    assert view.confidence > 0
    assert view.signal_kinds  # convergence signals present
    # cited_evidence_ids is the union of the two entities' evidence grounding.
    assert set(view.cited_evidence_ids) == {100, 101}

    # READ-ONLY: it never MERGEs a correlation edge back into the graph (no apply_plan).
    edges_after = backend.fetch_edges(_CASE)
    assert len(edges_after) == len(edges_before)
    assert not any(e["rel_type"] == "CORRELATED_WITH" for e in edges_after)


def test_attribution_source_endpoint_shape_via_api() -> None:
    from modules.api.tests.support import CASE_ID, build_rows, make_client

    case, rows = build_rows()
    # Wire a source that returns a fixed view so /correlations serializes the full envelope.
    from modules.api.correlations import CorrelationView

    class _Fixed:
        description = "fixed test source"

        def read(self, case_id):
            return (
                CorrelationView(
                    source_key="entity:100",
                    target_key="entity:101",
                    source_entity="evil.example",
                    target_entity="203.0.113.9",
                    signal_kinds=("shared_entity",),
                    independent_signal_count=1,
                    single_signal=True,
                    confidence=0.6,
                    cited_evidence_ids=(1,),
                ),
            )

    client, _, _ = make_client(case=case, rows=rows, correlation_source=_Fixed())
    body = client.get(f"/cases/{CASE_ID}/correlations").json()
    assert body["tier"] == "probabilistic"
    assert body["awaiting_human_review"] is True
    assert body["note"] == "fixed test source"
    (corr,) = body["correlations"]
    assert corr["signal_kinds"] == ["shared_entity"]
    assert corr["confidence"] == 0.6
    assert corr["cited_evidence_ids"] == [1]
