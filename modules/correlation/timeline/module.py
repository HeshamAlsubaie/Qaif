"""The timeline reconciliation module (Layer 4): ``correlation.timeline``.

Assembles ALL of a case's timestamped events (from the Postgres source of truth) into ONE
timeline ordered on UTC, and surfaces every timing ambiguity as an explicit finding rather than
silently choosing an order — a timeline that invents certainty about sequence is inadmissible.
It reads Layer 2/3 output and writes nothing back (custody/audit stay authoritative in Postgres);
its events reference entities by the same Postgres ids 4.1 projects onto graph nodes, so
"what happened when" and "what connects to what" are two joinable views of one case.

This is a Layer-4 correlation component, not a ForensicModule: it takes a case id, not Evidence,
and returns a :class:`~modules.correlation.timeline.models.TimelineResult`. It never calls an
ingestion/analysis module or the Layer-5 agent (§4 downward-only).
"""

from __future__ import annotations

from .config import TimelineConfig
from .models import TimelineResult
from .reader import TimelineSource
from .reconcile import reconcile

_MODULE_ID = "correlation.timeline"
_MODULE_VERSION = "1.0.0"


class CorrelationTimelineModule:
    """Reconciles a case's stored events into one UTC-ordered, ambiguity-surfacing timeline."""

    module_id: str = _MODULE_ID
    module_version: str = _MODULE_VERSION

    def __init__(self, source: TimelineSource, config: TimelineConfig) -> None:
        self._source = source
        self._config = config

    def reconcile_case(self, case_id: int) -> TimelineResult:
        """Read *case_id*'s events from Postgres and reconcile them into a timeline.

        Orders on UTC and returns the events plus the timeline-level findings: the four ambiguity
        kinds (probabilistic — an uncertain order is never presented as fact) and a confirmed
        summary. Reads only; nothing is written back to Postgres.
        """
        events = self._source.read(case_id)
        return reconcile(case_id, events, self._config)
