"""The constrained read view (R5 / Boundary 1): fixed functions that summarize a case.

The agent reads the case ONLY through these pre-written read functions — it never gets a raw DB
handle and never composes a query. They reuse the Layer-4 read paths (4.1 graph backend, 4.2
timeline, 4.3 attribution's PURE engine — which writes nothing) and return a
:class:`RawCaseView`. The LLM later receives a *sanitized* summary of this view as text input; there
is no path from the model's output back into a query or a write.
"""

from __future__ import annotations

from collections import defaultdict

from modules.correlation.attribution import (
    attribute,
    graph_view_from_backend,
    timeline_view_from_result,
)
from modules.correlation.attribution.config import AttributionConfig
from modules.correlation.graph import GraphBackend
from modules.correlation.timeline import (
    AMBIGUITY_CLOCK_SKEW,
    AMBIGUITY_PRECISION_OVERLAP,
    AMBIGUITY_TIE,
    CorrelationTimelineModule,
    TimelineConfig,
    TimelineSource,
)

from .models import RawCaseView, RawCorrelation, RawEdge, RawEntity, RawTimeline

_COOCCURRENCE_KINDS = (AMBIGUITY_TIE, AMBIGUITY_PRECISION_OVERLAP, AMBIGUITY_CLOCK_SKEW)
_CORRELATION_KIND = "correlation"


class CaseReader:
    """Reads a case into a :class:`RawCaseView` via the fixed Layer-4 read paths (read-only)."""

    def __init__(
        self,
        graph_backend: GraphBackend,
        timeline_source: TimelineSource,
        *,
        timeline_config: TimelineConfig | None = None,
        attribution_config: AttributionConfig | None = None,
    ) -> None:
        self._backend = graph_backend
        self._timeline_source = timeline_source
        self._timeline_config = timeline_config or TimelineConfig()
        self._attribution_config = attribution_config or AttributionConfig()

    def read_case(self, case_id: int) -> RawCaseView:
        """Summarize *case_id* from the graph, timeline, and correlations (writes nothing)."""
        nodes = self._backend.fetch_nodes(case_id)
        edges = self._backend.fetch_edges(case_id)

        degree: dict[str, int] = defaultdict(int)
        raw_edges: list[RawEdge] = []
        for edge in edges:
            if edge.get("kind") == _CORRELATION_KIND:
                continue  # correlation edges are inferences, not structural degree
            degree[edge["source_key"]] += 1
            degree[edge["target_key"]] += 1
            raw_edges.append(
                RawEdge(
                    rel_type=edge["rel_type"],
                    kind=edge["kind"],
                    tier=edge["tier"],
                    source_key=edge["source_key"],
                    target_key=edge["target_key"],
                )
            )

        entities = tuple(
            RawEntity(
                key=n["key"],
                entity_type=n["entity_type"],
                identity_class=n["identity_class"],
                tier=n["tier"],
                value=n["value"],
                evidence_ids=tuple(n.get("evidence_ids") or ()),
                evidence_orphan=bool(n.get("evidence_orphan")),
                degree=degree.get(n["key"], 0),
            )
            for n in nodes
        )

        # 4.3 correlations via its PURE engine — read-only, writes NO edges (unlike attribute_case).
        graph_view = graph_view_from_backend(self._backend, case_id)
        timeline_result = CorrelationTimelineModule(
            self._timeline_source, self._timeline_config
        ).reconcile_case(case_id)
        timeline_view = timeline_view_from_result(case_id, timeline_result)
        attribution = attribute(graph_view, timeline_view, self._attribution_config)
        correlations = tuple(
            RawCorrelation(
                source_key=c.source_key,
                target_key=c.target_key,
                signal_kinds=tuple(sorted({s.kind for s in c.signals})),
                independent_signal_count=c.independent_signal_count,
                single_signal=c.single_signal,
                confidence=c.confidence,
            )
            for c in attribution.correlations
        )

        event_kind_counts: dict[str, int] = defaultdict(int)
        assumed_tz = 0
        for event in timeline_result.events:
            event_kind_counts[event.event_kind] += 1
            if event.tz_assumed:
                assumed_tz += 1
        cooccurrence_counts: dict[str, int] = defaultdict(int)
        for finding in timeline_result.findings:
            if finding.kind in _COOCCURRENCE_KINDS:
                cooccurrence_counts[finding.kind] += 1

        evidence_ids = tuple(sorted({eid for e in entities for eid in e.evidence_ids}))
        return RawCaseView(
            case_id=case_id,
            entities=entities,
            edges=tuple(raw_edges),
            correlations=correlations,
            timeline=RawTimeline(
                event_count=len(timeline_result.events),
                event_kind_counts=dict(event_kind_counts),
                cooccurrence_counts=dict(cooccurrence_counts),
                assumed_tz_count=assumed_tz,
            ),
            evidence_ids=evidence_ids,
        )
