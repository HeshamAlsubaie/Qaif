"""Adapters that turn 4.1's graph and 4.2's timeline into the engine's pure input views.

Layer 4 READS Layer 2/3/4.1/4.2 output and calls no external API, no ML model, no ingestion/
analysis module. This reads the 4.1 graph via its backend (nodes + edges, with PRIOR correlation
edges filtered out so the engine never correlates on its own output) and the 4.2 timeline via its
reconcile result (events + the co-occurrence findings — tie / precision-overlap / clock-skew, which
are co-occurrence, never sequence).
"""

from __future__ import annotations

from modules.correlation.graph import GraphBackend
from modules.correlation.timeline import (
    AMBIGUITY_CLOCK_SKEW,
    AMBIGUITY_PRECISION_OVERLAP,
    AMBIGUITY_TIE,
    TimelineResult,
)

from .models import (
    GraphEdgeView,
    GraphNodeView,
    GraphView,
    TimelineCooccurrence,
    TimelineEventView,
    TimelineView,
)

# The 4.2 finding kinds that are CO-OCCURRENCE (not sequence): the only timeline signals attribution
# consumes, so it can never turn an indeterminate order into an inferred sequence.
_COOCCURRENCE_KINDS = frozenset({AMBIGUITY_TIE, AMBIGUITY_PRECISION_OVERLAP, AMBIGUITY_CLOCK_SKEW})

_CORRELATION_KIND = "correlation"


def graph_view_from_backend(backend: GraphBackend, case_id: int) -> GraphView:
    """Read the 4.1 graph into a :class:`GraphView` (prior correlation edges excluded)."""
    nodes = tuple(
        GraphNodeView(
            key=n["key"],
            entity_type=n["entity_type"],
            identity_class=n["identity_class"],
            tier=n["tier"],
            value=n["value"],
            normalized_value=n["normalized_value"],
            pg_entity_ids=tuple(n.get("pg_entity_ids") or ()),
            evidence_ids=tuple(n.get("evidence_ids") or ()),
        )
        for n in backend.fetch_nodes(case_id)
    )
    edges = tuple(
        GraphEdgeView(
            edge_key=e["edge_key"],
            rel_type=e["rel_type"],
            kind=e["kind"],
            tier=e["tier"],
            source_key=e["source_key"],
            target_key=e["target_key"],
            evidence_id=e.get("evidence_id"),
            pg_relationship_id=e.get("pg_relationship_id"),
        )
        for e in backend.fetch_edges(case_id)
        if e.get("kind") != _CORRELATION_KIND  # never re-correlate on our own output
    )
    return GraphView(case_id=case_id, nodes=nodes, edges=edges)


def timeline_view_from_result(case_id: int, result: TimelineResult) -> TimelineView:
    """Read a 4.2 :class:`TimelineResult` into a :class:`TimelineView` (co-occurrence only)."""
    events = tuple(
        TimelineEventView(
            event_key=ev.event_key,
            entity_ids=ev.entity_ids,
            event_kind=ev.event_kind,
            source_row_id=ev.source_row_id,
        )
        for ev in result.events
    )
    cooccurrences = tuple(
        TimelineCooccurrence(kind=f.kind, event_keys=f.event_keys)
        for f in result.findings
        if f.kind in _COOCCURRENCE_KINDS and len(f.event_keys) == 2
    )
    return TimelineView(case_id=case_id, events=events, cooccurrences=cooccurrences)
