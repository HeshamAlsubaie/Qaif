"""Attribution module (Layer 4): ``correlation.attribution`` — the final correlation module.

Examines the 4.1 graph and 4.2 timeline and surfaces PROBABLE relationships not already confirmed
— from converging structural/temporal signals (a shared strong-identity entity, a SAME_AS
proximity, timeline co-occurrence, shared evidence). Every correlation is PROBABILISTIC and
machine-inferred (R4 + R6): confidence rises only with INDEPENDENT signal convergence (signals
resting on the same fact count once), correlation edges are written ``tier=probabilistic`` ALWAYS
(a confirmed-only query excludes them), and each awaits human promotion — this module writes nothing
confirmed and has no promotion path.
"""

from __future__ import annotations

from .config import AttributionConfig
from .engine import attribute, build_correlation_edges
from .errors import CorrelationAttributionError
from .models import (
    SIGNAL_CO_OCCURRENCE,
    SIGNAL_SAME_AS,
    SIGNAL_SHARED_ENTITY,
    SIGNAL_TIMELINE_PROXIMITY,
    AttributionResult,
    Correlation,
    CorrelationFinding,
    GraphEdgeView,
    GraphNodeView,
    GraphView,
    Signal,
    TimelineCooccurrence,
    TimelineEventView,
    TimelineView,
)
from .module import CorrelationAttributionModule
from .reader import graph_view_from_backend, timeline_view_from_result
from .signals import collect_signals, independent_signal_count

__all__ = [
    "SIGNAL_CO_OCCURRENCE",
    "SIGNAL_SAME_AS",
    "SIGNAL_SHARED_ENTITY",
    "SIGNAL_TIMELINE_PROXIMITY",
    "AttributionConfig",
    "AttributionResult",
    "Correlation",
    "CorrelationAttributionError",
    "CorrelationAttributionModule",
    "CorrelationFinding",
    "GraphEdgeView",
    "GraphNodeView",
    "GraphView",
    "Signal",
    "TimelineCooccurrence",
    "TimelineEventView",
    "TimelineView",
    "attribute",
    "build_correlation_edges",
    "collect_signals",
    "graph_view_from_backend",
    "independent_signal_count",
    "timeline_view_from_result",
]
