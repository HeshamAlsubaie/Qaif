"""Pure helpers that turn a raw Postgres event row into an R8-complete :class:`TimelineEvent`.

Kept database-free so they are unit-testable directly: classify whether the recorded tz is a real
zone or an "assumed" marker, reconstruct the original local wall-clock from ``utc + tz`` (R8 — the
original is derived, never dropped), and resolve an event's precision from config/attributes.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta, timezone
from typing import Any
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from .config import TimelineConfig
from .models import VALID_PRECISIONS, TimelineEvent


def classify_tz(raw_tz: str | None, config: TimelineConfig) -> tuple[str | None, bool, str | None]:
    """Return ``(original_tz, tz_assumed, assumed_tz)`` for a recorded tz label.

    A blank/marker label (or ``None``) means the zone was NOT recorded at source, so the UTC rests
    on an assumption: ``original_tz`` is ``None`` (the missing original is recorded as missing,
    not invented), ``tz_assumed`` is ``True``, and ``assumed_tz`` is the zone the module is taken
    to have assumed. Otherwise the recorded label is kept verbatim.
    """
    if config.is_assumed_marker(raw_tz):
        return None, True, config.assumed_tz
    assert raw_tz is not None  # is_assumed_marker(None) is True, so raw_tz is a real string here
    return raw_tz.strip(), False, None


def _zone(label: str) -> ZoneInfo | timezone | None:
    """Resolve a tz label (IANA key, ``±HH:MM`` offset, or ``UTC``) to a tzinfo, or ``None``."""
    text = label.strip()
    if text.upper() == "UTC":
        return UTC
    if (text.startswith(("+", "-"))) and ":" in text:
        try:
            sign = 1 if text[0] == "+" else -1
            hours, minutes = (int(part) for part in text[1:].split(":", 1))
        except ValueError:
            return None
        return timezone(sign * timedelta(hours=hours, minutes=minutes))
    try:
        return ZoneInfo(text)
    except (ZoneInfoNotFoundError, ValueError):
        return None


def reconstruct_local(utc: datetime, zone_label: str | None) -> str:
    """Reconstruct the original local wall-clock (ISO 8601) from *utc* and its zone (R8).

    When *zone_label* resolves, the same instant is rendered in that zone (offset preserved). When
    it is ``None`` or unresolvable, the UTC wall-clock is returned as the honest fallback — the
    caller has already flagged that the zone was assumed, so this never silently claims a local
    time it cannot derive.
    """
    if zone_label is None:
        return utc.isoformat()
    zone = _zone(zone_label)
    if zone is None:
        return utc.isoformat()
    return utc.astimezone(zone).isoformat()


def resolve_precision(
    source_module: str, attributes: dict[str, Any] | None, config: TimelineConfig
) -> str:
    """Resolve an event's precision: a valid per-event ``attributes['precision']`` wins, else the
    per-source configured precision, else the default."""
    if attributes is not None:
        candidate = attributes.get("precision")
        if isinstance(candidate, str) and candidate in VALID_PRECISIONS:
            return candidate
    return config.precision_for(source_module)


def make_event(
    *,
    case_id: int,
    utc: datetime,
    raw_original_tz: str | None,
    source_module: str,
    event_kind: str,
    source_row_id: int,
    entity_ids: tuple[int, ...],
    attributes: dict[str, Any] | None,
    config: TimelineConfig,
) -> TimelineEvent:
    """Build an R8-complete :class:`TimelineEvent` from a raw event row's parts."""
    original_tz, tz_assumed, assumed_tz = classify_tz(raw_original_tz, config)
    # Reconstruct local from the recorded zone, or from the assumed zone when none was recorded.
    original_local = reconstruct_local(utc, original_tz if not tz_assumed else assumed_tz)
    return TimelineEvent(
        event_key=f"{event_kind}#{source_row_id}",
        case_id=case_id,
        utc=utc,
        precision=resolve_precision(source_module, attributes, config),
        source_module=source_module,
        event_kind=event_kind,
        source_row_id=source_row_id,
        original_tz=original_tz,
        original_local=original_local,
        tz_assumed=tz_assumed,
        assumed_tz=assumed_tz,
        entity_ids=entity_ids,
    )
