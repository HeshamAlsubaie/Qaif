"""The attribution module (Layer 4): ``correlation.attribution`` — the final correlation module.

Examines the 4.1 case graph and the 4.2 timeline and surfaces PROBABLE relationships that are not
already confirmed — "these two entities likely relate" — from converging structural/temporal
signals. It NEVER asserts fact: every correlation is probabilistic, machine-inferred, tagged
awaiting human review (R4 + R6). It reads 4.1 (via its Neo4j backend) and 4.2 (via its timeline)
and calls no external API, no ML model, no ingestion/analysis module.

Output is probabilistic-only: CORRELATION findings and ``CORRELATED_WITH`` edges written into the
graph with ``tier=probabilistic`` ALWAYS — queryably separate from confirmed edges (a confirmed-only
query excludes every edge this module makes). Idempotent: edges MERGE on a stable correlation key,
so a re-run reconciles rather than duplicates. This module has NO promotion path and writes NOTHING
confirmed — a human promotes or rejects each correlation later.

This is a Layer-4 correlation component, not a ForensicModule: it takes a case id, not Evidence,
and returns an :class:`~modules.correlation.attribution.models.AttributionResult`.
"""

from __future__ import annotations

from modules.correlation.graph import GraphBackend, GraphPlan
from modules.correlation.timeline import (
    CorrelationTimelineModule,
    TimelineConfig,
    TimelineSource,
)

from .config import AttributionConfig
from .engine import attribute, build_correlation_edges
from .models import AttributionResult
from .reader import graph_view_from_backend, timeline_view_from_result

_MODULE_ID = "correlation.attribution"
_MODULE_VERSION = "1.0.0"


class CorrelationAttributionModule:
    """Infers probable relationships, written as probabilistic graph edges (never confirmed)."""

    module_id: str = _MODULE_ID
    module_version: str = _MODULE_VERSION

    def __init__(
        self,
        graph_backend: GraphBackend,
        timeline_source: TimelineSource,
        config: AttributionConfig,
        timeline_config: TimelineConfig | None = None,
    ) -> None:
        self._backend = graph_backend
        self._timeline_source = timeline_source
        self._config = config
        self._timeline_config = timeline_config or TimelineConfig()

    def attribute_case(self, case_id: int) -> AttributionResult:
        """Read the graph + timeline, infer correlations, and MERGE probabilistic edges into Neo4j.

        Returns the :class:`AttributionResult` (correlations + probabilistic findings). The
        correlation edges written are ALWAYS ``tier=probabilistic`` and machine-inferred (R4/R6);
        the MERGE is idempotent (stable correlation key), so re-running never duplicates them, and
        nothing confirmed is ever written.
        """
        graph_view = graph_view_from_backend(self._backend, case_id)
        timeline_result = CorrelationTimelineModule(
            self._timeline_source, self._timeline_config
        ).reconcile_case(case_id)
        timeline_view = timeline_view_from_result(case_id, timeline_result)

        result = attribute(graph_view, timeline_view, self._config)
        edges = build_correlation_edges(result.findings)

        self._backend.ensure_schema()
        # nodes=() — the entities already exist (projected by 4.1); we only add correlation edges.
        self._backend.apply_plan(GraphPlan(case_id=case_id, nodes=(), edges=edges))
        return result
