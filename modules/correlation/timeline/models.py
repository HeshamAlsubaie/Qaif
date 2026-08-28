"""DTOs and precision primitives for the timeline reconciliation (correlation.timeline).

These decouple the pure reconciler from SQLAlchemy: the reader loads Postgres event rows into
:class:`TimelineEvent`s, the reconciler orders them on UTC and emits :class:`TimelineFinding`s
(the four ambiguity kinds + a summary) into a :class:`TimelineResult`. Nothing here imports a
database, so the reconciliation logic is unit-testable in memory.

R8 is carried on every event: BOTH the UTC instant and the original zone/local are kept. When the
original tz was NOT recorded, that is not silently dropped — ``original_tz`` is ``None``,
``tz_assumed`` is set, and the assumed zone used to derive UTC is recorded (surfaced as an
explicit finding, never hidden).

Precision (second|minute|hour|day) is a first-class property: it defines the *window* an event
actually pins down, so two events whose windows overlap cannot be ordered relative to each other.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Literal

# -- precision --------------------------------------------------------------

Precision = Literal["second", "minute", "hour", "day"]

SECOND: Precision = "second"
MINUTE: Precision = "minute"
HOUR: Precision = "hour"
DAY: Precision = "day"

VALID_PRECISIONS: frozenset[str] = frozenset({SECOND, MINUTE, HOUR, DAY})

# Finer precision sorts first when UTC ties; also used to decide "is this the finest level".
PRECISION_RANK: dict[str, int] = {SECOND: 0, MINUTE: 1, HOUR: 2, DAY: 3}

# The span, in seconds, an event of each precision actually pins down (its window granularity).
_PRECISION_SECONDS: dict[str, int] = {SECOND: 1, MINUTE: 60, HOUR: 3600, DAY: 86_400}


def precision_window(utc: datetime, precision: str) -> tuple[datetime, datetime]:
    """Return the ``[start, end)`` window a *precision*-level timestamp actually pins down.

    A ``day``-precision event stored at midnight covers the whole day; a ``second``-precision one
    covers a single second. Two events whose windows intersect are not orderable relative to each
    other — this is the geometry the reconciler uses for the coarse-precision ambiguity.
    """
    if precision == DAY:
        start = utc.replace(hour=0, minute=0, second=0, microsecond=0)
    elif precision == HOUR:
        start = utc.replace(minute=0, second=0, microsecond=0)
    elif precision == MINUTE:
        start = utc.replace(second=0, microsecond=0)
    else:  # SECOND (finest)
        start = utc.replace(microsecond=0)
    return start, start + timedelta(seconds=_PRECISION_SECONDS[precision])


def windows_overlap(a_utc: datetime, a_prec: str, b_utc: datetime, b_prec: str) -> bool:
    """Whether two events' precision windows intersect (⇒ relative order indeterminate)."""
    a_start, a_end = precision_window(a_utc, a_prec)
    b_start, b_end = precision_window(b_utc, b_prec)
    return a_start < b_end and b_start < a_end


# -- ambiguity kinds --------------------------------------------------------

AMBIGUITY_ASSUMED_TZ = "assumed_tz"
AMBIGUITY_PRECISION_OVERLAP = "precision_overlap"
AMBIGUITY_CLOCK_SKEW = "clock_skew"
AMBIGUITY_TIE = "tie"
FINDING_SUMMARY = "summary"


# -- events -----------------------------------------------------------------


@dataclass(frozen=True)
class TimelineEvent:
    """One timestamped event on the case timeline (R8-complete, entity-linked by Postgres id).

    ``utc`` is the ordered instant. R8: ``original_tz`` is the zone recorded at source (``None``
    when it was NOT recorded — an assumption, flagged via ``tz_assumed``/``assumed_tz``), and
    ``original_local`` is the reconstructed original wall-clock ISO string. ``entity_ids`` are the
    Postgres entity ids this event involves — the SAME ids 4.1 projects onto graph nodes, so a
    timeline event and a graph node join on id. ``has_linked_entity`` is ``False`` for a pure
    activity event (recorded explicitly, never silent).
    """

    event_key: str
    case_id: int
    utc: datetime
    precision: str
    source_module: str
    event_kind: str
    source_row_id: int
    original_tz: str | None
    original_local: str
    tz_assumed: bool
    assumed_tz: str | None
    entity_ids: tuple[int, ...] = ()

    @property
    def has_linked_entity(self) -> bool:
        return bool(self.entity_ids)


# -- findings ---------------------------------------------------------------


@dataclass(frozen=True)
class TimelineFinding:
    """A timeline-level finding. R4: probabilistic (uncertain order) or confirmed (a plain fact).

    A probabilistic finding (the four ambiguity kinds) MUST carry a confidence plus non-empty
    ``method_description`` and ``limitations``; a confirmed finding (the summary) carries none —
    an uncertain ordering is never presented as fact. ``event_keys`` name the events involved;
    ``entity_ids`` the Postgres entities they touch.
    """

    kind: str
    output_type: Literal["confirmed", "probabilistic"]
    summary: str
    method_description: str = ""
    limitations: str = ""
    confidence: float | None = None
    event_keys: tuple[str, ...] = ()
    entity_ids: tuple[int, ...] = ()

    def __post_init__(self) -> None:
        if self.output_type == "probabilistic":
            if self.confidence is None or not 0.0 <= self.confidence <= 1.0:
                raise ValueError(
                    "a probabilistic timeline finding needs a confidence in [0, 1] (R4)"
                )
            if not self.method_description.strip():
                raise ValueError("a probabilistic timeline finding needs a method_description (R4)")
            if not self.limitations.strip():
                raise ValueError("a probabilistic timeline finding needs limitations (R4)")
        elif self.confidence is not None:
            raise ValueError("a confirmed timeline finding must not carry a confidence (R4)")


@dataclass(frozen=True)
class TimelineResult:
    """The reconciled timeline for one case: events ordered on UTC + the timeline-level findings."""

    case_id: int
    events: tuple[TimelineEvent, ...] = ()
    findings: tuple[TimelineFinding, ...] = field(default_factory=tuple)

    @property
    def probabilistic_findings(self) -> tuple[TimelineFinding, ...]:
        return tuple(f for f in self.findings if f.output_type == "probabilistic")

    @property
    def confirmed_findings(self) -> tuple[TimelineFinding, ...]:
        return tuple(f for f in self.findings if f.output_type == "confirmed")

    def findings_of_kind(self, kind: str) -> tuple[TimelineFinding, ...]:
        return tuple(f for f in self.findings if f.kind == kind)
