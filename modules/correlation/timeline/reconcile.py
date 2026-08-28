"""The pure timeline reconciler: order events on UTC, surface ambiguity, never invent order.

This is where the forensic rule lives, with NO database dependency: assemble a case's events into
ONE order on UTC and emit an explicit finding for every kind of timing ambiguity rather than
silently choosing a sequence. The four kinds:

1. **Assumed tz** (per event) — the original tz was not recorded, so this event's UTC is an
   assumption; it is still placed, but marked that its position rests on one.
2. **Precision overlap** (pair) — the two events' precision windows intersect (e.g. two
   day-precision events on the same day), so their relative order is indeterminate.
3. **Clock skew** (pair) — two events from *different* sources within the skew threshold MAY be
   simultaneous or reversed; the sequence is not asserted.
4. **Tie** (pair) — identical UTC at the finest precision is co-occurrence, not a sequence.

Order is definite (and thus confirmed) only where UTC + precision leave no overlap/skew/tie. The
summary is a plain confirmed fact; every ambiguity finding is probabilistic (R4).
"""

from __future__ import annotations

from datetime import datetime

from .config import TimelineConfig
from .models import (
    AMBIGUITY_ASSUMED_TZ,
    AMBIGUITY_CLOCK_SKEW,
    AMBIGUITY_PRECISION_OVERLAP,
    AMBIGUITY_TIE,
    FINDING_SUMMARY,
    PRECISION_RANK,
    SECOND,
    TimelineEvent,
    TimelineFinding,
    TimelineResult,
    windows_overlap,
)

_ASSUMED_TZ_LIMITATIONS = (
    "This event's original timezone was NOT recorded at source, so its UTC — and therefore its "
    "position on the timeline — rests on an assumption, not a fact. The event is placed but its "
    "ordering must not be treated as certain; recover the source timezone to confirm it."
)
_PRECISION_LIMITATIONS = (
    "These two events' precision windows overlap, so their relative order is INDETERMINATE — one "
    "or both are recorded at a coarser precision (e.g. day-level) than the gap between them. No "
    "order is asserted; they occupy the same window."
)
_SKEW_LIMITATIONS = (
    "These two events come from different sources within the clock-skew threshold; real clocks "
    "disagree, so they MAY be simultaneous or reversed. The surfaced order is not asserted as "
    "definite; only a shared, verified clock could establish it."
)
_TIE_LIMITATIONS = (
    "These events share an identical UTC instant at the finest precision: that is co-occurrence, "
    "not a definite sequence. Neither is asserted to precede the other."
)


def reconcile(
    case_id: int, events: tuple[TimelineEvent, ...], config: TimelineConfig
) -> TimelineResult:
    """Order *events* on UTC and return the timeline plus its ambiguity + summary findings."""
    ordered = tuple(
        sorted(
            events,
            key=lambda e: (
                e.utc,
                PRECISION_RANK[e.precision],
                e.source_module,
                e.event_kind,
                e.source_row_id,
            ),
        )
    )
    findings: list[TimelineFinding] = [_summary_finding(ordered, config)]
    findings.extend(_assumed_tz_findings(ordered, config))
    findings.extend(_pair_findings(ordered, config))
    return TimelineResult(case_id=case_id, events=ordered, findings=tuple(findings))


# -- ambiguity #1: assumed tz (per event) -----------------------------------


def _assumed_tz_findings(
    events: tuple[TimelineEvent, ...], config: TimelineConfig
) -> list[TimelineFinding]:
    out: list[TimelineFinding] = []
    for event in events:
        if not event.tz_assumed:
            continue
        out.append(
            TimelineFinding(
                kind=AMBIGUITY_ASSUMED_TZ,
                output_type="probabilistic",
                summary=(
                    f"UTC derived from assumed tz ({event.assumed_tz}) — not recorded at source "
                    f"for {event.event_kind} #{event.source_row_id} ({event.source_module}) at "
                    f"{event.utc.isoformat()}. The event is placed, but its position rests on an "
                    f"assumption."
                ),
                method_description=(
                    "The source row carried no original timezone (a blank/unknown marker), so UTC "
                    f"was taken under the assumed zone '{event.assumed_tz}'. The original is "
                    "recorded as missing (original_tz=None), never invented."
                ),
                limitations=_ASSUMED_TZ_LIMITATIONS,
                confidence=config.ambiguity_confidence,
                event_keys=(event.event_key,),
                entity_ids=event.entity_ids,
            )
        )
    return out


# -- ambiguities #2-#4: pairwise --------------------------------------------


def _pair_findings(
    events: tuple[TimelineEvent, ...], config: TimelineConfig
) -> list[TimelineFinding]:
    out: list[TimelineFinding] = []
    for i in range(len(events)):
        a = events[i]
        for j in range(i + 1, len(events)):
            b = events[j]
            if not _near(a, b, config):
                continue
            kind = _classify_pair(a, b, config)
            if kind is not None:
                out.append(_pair_finding(kind, a, b, config))
    return out


def _near(a: TimelineEvent, b: TimelineEvent, config: TimelineConfig) -> bool:
    """A cheap prefilter: only pairs that could overlap or fall within skew are worth checking."""
    if windows_overlap(a.utc, a.precision, b.utc, b.precision):
        return True
    return _gap_seconds(a, b) <= config.skew_threshold_seconds


def _classify_pair(a: TimelineEvent, b: TimelineEvent, config: TimelineConfig) -> str | None:
    """Return the single most-specific ambiguity kind for a pair, or ``None`` if order is clear."""
    if windows_overlap(a.utc, a.precision, b.utc, b.precision):
        if a.utc == b.utc and a.precision == SECOND and b.precision == SECOND:
            return AMBIGUITY_TIE
        return AMBIGUITY_PRECISION_OVERLAP
    if (
        a.source_module != b.source_module
        and 0 < _gap_seconds(a, b) <= config.skew_threshold_seconds
    ):
        return AMBIGUITY_CLOCK_SKEW
    return None


def _gap_seconds(a: TimelineEvent, b: TimelineEvent) -> float:
    return abs((b.utc - a.utc).total_seconds())


def _pair_finding(
    kind: str, a: TimelineEvent, b: TimelineEvent, config: TimelineConfig
) -> TimelineFinding:
    pair = (
        f"[{a.event_kind} #{a.source_row_id} ({a.source_module})] and "
        f"[{b.event_kind} #{b.source_row_id} ({b.source_module})]"
    )
    entity_ids = tuple(sorted(set(a.entity_ids) | set(b.entity_ids)))
    keys = (a.event_key, b.event_key)
    if kind == AMBIGUITY_TIE:
        summary = (
            f"Co-occurring (identical UTC {a.utc.isoformat()}): {pair}. Same instant, not a "
            f"definite sequence — neither precedes the other."
        )
        method = "Both events share the identical UTC instant at second precision; a tie co-occurs."
        limitations = _TIE_LIMITATIONS
    elif kind == AMBIGUITY_PRECISION_OVERLAP:
        summary = (
            f"Same-window, relative order indeterminate: {pair}. Precisions "
            f"({a.precision}/{b.precision}) leave their windows overlapping around "
            f"{a.utc.isoformat()}; no order is asserted."
        )
        method = (
            "The two events' precision windows intersect, so no relative order can be asserted."
        )
        limitations = _PRECISION_LIMITATIONS
    else:  # AMBIGUITY_CLOCK_SKEW
        summary = (
            f"Within skew window — relative order uncertain: {pair}. The cross-source gap "
            f"({_gap_seconds(a, b):.3f}s) is within the {config.skew_threshold_seconds:g}s "
            f"threshold; they may be simultaneous or reversed."
        )
        method = (
            "The two events are from different sources within the "
            f"{config.skew_threshold_seconds:g}s clock-skew threshold; sub-threshold cross-source "
            "gaps are not asserted as ordered."
        )
        limitations = _SKEW_LIMITATIONS
    return TimelineFinding(
        kind=kind,
        output_type="probabilistic",
        summary=summary,
        method_description=method,
        limitations=limitations,
        confidence=config.ambiguity_confidence,
        event_keys=keys,
        entity_ids=entity_ids,
    )


# -- summary (confirmed) ----------------------------------------------------


def _summary_finding(events: tuple[TimelineEvent, ...], config: TimelineConfig) -> TimelineFinding:
    span = _span(events)
    assumed = sum(1 for e in events if e.tz_assumed)
    indeterminate_pairs = sum(
        1
        for i in range(len(events))
        for j in range(i + 1, len(events))
        if _near(events[i], events[j], config)
        and _classify_pair(events[i], events[j], config) is not None
    )
    linked = sum(1 for e in events if e.has_linked_entity)
    summary = (
        f"Timeline of {len(events)} event(s){span}: {assumed} with an assumed (unrecorded) "
        f"timezone, {indeterminate_pairs} pair(s) whose relative order is indeterminate "
        f"(precision/skew/tie), {linked} event(s) linked to a Postgres entity. Ordered on UTC; "
        f"every ambiguity is surfaced as its own finding, never silently resolved."
    )
    return TimelineFinding(kind=FINDING_SUMMARY, output_type="confirmed", summary=summary)


def _span(events: tuple[TimelineEvent, ...]) -> str:
    if not events:
        return " (no events)"
    lo: datetime = min(e.utc for e in events)
    hi: datetime = max(e.utc for e in events)
    return f" spanning {lo.isoformat()} .. {hi.isoformat()}"
