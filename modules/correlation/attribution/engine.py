"""The pure attribution engine: graph + timeline views -> probabilistic correlations.

NO database dependency, so every inference rule is unit-testable in memory. It collects the
evidence-grounded signals for each candidate pair, judges how many are INDEPENDENT (so converging
signals raise confidence but the same fact seen twice does not), scores by convergence, and emits
PROBABILISTIC correlations + findings + graph edges — never a confirmed assertion (R4 + R6).

A pair already joined by a CONFIRMED relationship is skipped: this module surfaces PROBABLE links
that are not already confirmed, it does not re-state confirmed facts.
"""

from __future__ import annotations

from modules.correlation.graph import TIER_CONFIRMED, TIER_PROBABILISTIC, EdgeSpec

from .config import AttributionConfig
from .models import (
    AttributionResult,
    Correlation,
    CorrelationFinding,
    GraphNodeView,
    GraphView,
    Signal,
    TimelineView,
)
from .signals import Pair, collect_signals, independent_signal_count

_CORRELATED_WITH = "CORRELATED_WITH"
_MODULE_ID = "correlation.attribution"

_LIMITATIONS = (
    "A correlation is a PROBABLE link, NEVER a confirmed fact (R4): it is tier=probabilistic, "
    "excluded from any confirmed-only query. It is machine-inferred from structural/temporal "
    "signals and must be PROMOTED or REJECTED by a human before it can enter a report (R6) — this "
    "module has no promotion path and writes nothing confirmed. A single-signal correlation is a "
    "weak lead. Timeline signals are co-occurrence (indeterminate order), never evidence of a "
    "sequence. Confidence reflects only how many INDEPENDENT signals converge, capped below "
    "certainty."
)


def attribute(
    graph: GraphView, timeline: TimelineView, config: AttributionConfig
) -> AttributionResult:
    """Infer probable relationships for a case from converging structural/temporal signals."""
    node_by_key = {n.key: n for n in graph.nodes}
    confirmed = _confirmed_pairs(graph)
    by_pair = collect_signals(graph, timeline, config)

    correlations: list[Correlation] = []
    findings: list[CorrelationFinding] = []
    for pair in sorted(by_pair):
        if pair in confirmed:
            continue  # already a confirmed fact — not this module's job to re-assert it
        source_key, target_key = pair
        if source_key not in node_by_key or target_key not in node_by_key:
            continue  # a signal endpoint that is not a projected node (defensive)
        signals = tuple(sorted(by_pair[pair], key=lambda s: (s.kind, s.description)))
        groups = independent_signal_count(list(signals))
        confidence = config.confidence_for(groups)
        correlation = _build_correlation(
            graph.case_id,
            node_by_key[source_key],
            node_by_key[target_key],
            signals,
            groups,
            confidence,
        )
        correlations.append(correlation)
        findings.append(_build_finding(correlation))
    return AttributionResult(
        case_id=graph.case_id, correlations=tuple(correlations), findings=tuple(findings)
    )


def _confirmed_pairs(graph: GraphView) -> set[Pair]:
    """Pairs already joined by a CONFIRMED projected relationship (skip — already fact)."""
    pairs: set[Pair] = set()
    for edge in graph.edges:
        if edge.kind == "relationship" and edge.tier == TIER_CONFIRMED:
            a, b = edge.source_key, edge.target_key
            pairs.add((a, b) if a <= b else (b, a))
    return pairs


def _build_correlation(
    case_id: int,
    source_node: GraphNodeView,
    target_node: GraphNodeView,
    signals: tuple[Signal, ...],
    groups: int,
    confidence: float,
) -> Correlation:
    a, b = sorted((source_node.key, target_node.key))
    return Correlation(
        case_id=case_id,
        source_key=a,
        target_key=b,
        source_entity=f"{source_node.entity_type} '{source_node.value}'",
        target_entity=f"{target_node.entity_type} '{target_node.value}'",
        source_pg_ids=source_node.pg_entity_ids,
        target_pg_ids=target_node.pg_entity_ids,
        signals=signals,
        independent_signal_count=groups,
        single_signal=groups == 1,
        confidence=confidence,
        edge_key=f"correlation|{case_id}|{a}|{b}",
    )


def _build_finding(correlation: Correlation) -> CorrelationFinding:
    kinds = ", ".join(sorted({s.kind for s in correlation.signals}))
    weak = " (single-signal, weak lead)" if correlation.single_signal else ""
    summary = (
        f"{correlation.source_entity} likely relates to {correlation.target_entity}: "
        f"{correlation.independent_signal_count} independent signal(s) [{kinds}], confidence "
        f"{correlation.confidence:.2f}{weak}. A probable link awaiting human review — not a fact."
    )
    signal_lines = "; ".join(
        f"{s.kind}: {s.description} [facts: {', '.join(s.facts)}]" for s in correlation.signals
    )
    method = (
        f"Machine-inferred from {len(correlation.signals)} raw signal(s) collapsed to "
        f"{correlation.independent_signal_count} INDEPENDENT signal(s) by shared grounding facts "
        f"(signals resting on the same underlying fact are counted once). "
        f"Signals — {signal_lines}. Confidence {correlation.confidence:.2f} rises only with "
        f"independent-signal convergence: a single signal is a weak lead; agreeing independent "
        f"signals raise it, capped below certainty. MACHINE-INFERRED — AWAITS HUMAN REVIEW (R6); "
        f"this module writes nothing confirmed and has no promotion path."
    )
    return CorrelationFinding(
        kind="correlation",
        output_type="probabilistic",
        summary=summary,
        method_description=method,
        limitations=_LIMITATIONS,
        confidence=correlation.confidence,
        correlation=correlation,
    )


def build_correlation_edges(findings: tuple[CorrelationFinding, ...]) -> tuple[EdgeSpec, ...]:
    """Map correlation findings to graph edges: ALWAYS tier=probabilistic, machine-inferred."""
    edges: list[EdgeSpec] = []
    for finding in findings:
        correlation = finding.correlation
        edges.append(
            EdgeSpec(
                edge_key=correlation.edge_key,
                case_id=correlation.case_id,
                rel_type=_CORRELATED_WITH,
                kind="correlation",
                tier=TIER_PROBABILISTIC,  # NEVER confirmed — the point of the module
                source_key=correlation.source_key,
                target_key=correlation.target_key,
                confidence=correlation.confidence,
                source_module=_MODULE_ID,
                # The edge carries its signals + the awaits-review marker in its method_description.
                method_description=(
                    f"AWAITS HUMAN REVIEW (R6) — machine-inferred correlation "
                    f"[{', '.join(sorted({s.kind for s in correlation.signals}))}], "
                    f"{correlation.independent_signal_count} independent signal(s). "
                    + finding.method_description
                ),
                limitations=finding.limitations,
                evidence_id=None,
                pg_relationship_id=None,
            )
        )
    return tuple(edges)
