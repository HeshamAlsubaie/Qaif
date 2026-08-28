"""Timeline reconciliation module (Layer 4): ``correlation.timeline``.

Assembles all of a case's timestamped events (the Postgres source of truth) into ONE timeline
ordered on UTC, and SURFACES every timing ambiguity as an explicit finding instead of silently
picking an order: an unrecorded/assumed timezone, coarse-precision overlap, cross-source clock
skew, and exact ties. Order is confirmed only where UTC + precision make it definite; every
uncertain ordering is probabilistic (R4). R8 is preserved on every event (UTC + original tz/local
both kept), and events reference entities by the same Postgres ids 4.1 projects onto graph nodes.
"""

from __future__ import annotations

from .config import TimelineConfig
from .errors import CorrelationTimelineError
from .models import (
    AMBIGUITY_ASSUMED_TZ,
    AMBIGUITY_CLOCK_SKEW,
    AMBIGUITY_PRECISION_OVERLAP,
    AMBIGUITY_TIE,
    DAY,
    FINDING_SUMMARY,
    HOUR,
    MINUTE,
    SECOND,
    VALID_PRECISIONS,
    TimelineEvent,
    TimelineFinding,
    TimelineResult,
    precision_window,
    windows_overlap,
)
from .module import CorrelationTimelineModule
from .reader import PostgresTimelineSource, StaticTimelineSource, TimelineSource
from .reconcile import reconcile
from .resolve import classify_tz, make_event, reconstruct_local, resolve_precision

__all__ = [
    "AMBIGUITY_ASSUMED_TZ",
    "AMBIGUITY_CLOCK_SKEW",
    "AMBIGUITY_PRECISION_OVERLAP",
    "AMBIGUITY_TIE",
    "DAY",
    "FINDING_SUMMARY",
    "HOUR",
    "MINUTE",
    "SECOND",
    "VALID_PRECISIONS",
    "CorrelationTimelineError",
    "CorrelationTimelineModule",
    "PostgresTimelineSource",
    "StaticTimelineSource",
    "TimelineConfig",
    "TimelineEvent",
    "TimelineFinding",
    "TimelineResult",
    "TimelineSource",
    "classify_tz",
    "make_event",
    "precision_window",
    "reconcile",
    "reconstruct_local",
    "resolve_precision",
    "windows_overlap",
]
