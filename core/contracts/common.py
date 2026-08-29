"""Shared primitives for the plugin contract.

This module has no dependency on the contract models, so every other module in
``core.contracts`` can import from it without creating a cycle.
"""

from __future__ import annotations

import math
from datetime import UTC, datetime, timedelta
from typing import Any, Final, Literal

# The two — and only two — output modes a module may declare (CLAUDE.md §4).
OutputType = Literal["confirmed", "probabilistic"]
VALID_OUTPUT_TYPES: Final[frozenset[str]] = frozenset({"confirmed", "probabilistic"})


def require_utc(value: datetime) -> datetime:
    """Return *value* as a UTC-aware datetime, rejecting naive datetimes (R8).

    Assumes *value* is a ``datetime``. A naive datetime (no tzinfo, or a tzinfo
    that yields no offset) is a hard failure — it is never silently coerced to
    UTC. An aware datetime in another zone is converted to UTC (same instant),
    which is normalization, not coercion of an unknown wall-clock time.

    Converting to UTC discards the original offset from the datetime itself; R8
    requires that offset be preserved separately. The models therefore record it
    in a companion field (see :func:`zone_provenance` and
    :func:`fill_zone_provenance`) *before* this conversion runs.
    """
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError("datetime must be timezone-aware UTC; naive datetimes are rejected (R8)")
    return value.astimezone(UTC)


def zone_provenance(value: datetime) -> str:
    """Return a provenance label for an aware datetime's *original* timezone (R8).

    Prefers the IANA key when the tzinfo carries one (e.g. a ``ZoneInfo`` yields
    ``"Europe/Moscow"``); otherwise falls back to the fixed UTC offset rendered
    as ``±HH:MM``, with a zero offset rendered as ``"UTC"``. This is exactly the
    piece of information UTC-normalization throws away, and R8 exists to keep it.

    Assumes *value* is timezone-aware; a naive datetime is a caller error and
    raises ``ValueError`` (naive datetimes are rejected upstream by
    :func:`require_utc`).
    """
    key = getattr(value.tzinfo, "key", None)
    if isinstance(key, str) and key:
        return key
    offset = value.utcoffset()
    if offset is None:
        raise ValueError("cannot record the original timezone of a naive datetime (R8)")
    if offset == timedelta(0):
        return "UTC"
    total_minutes = round(offset.total_seconds() / 60)
    sign = "+" if total_minutes >= 0 else "-"
    hours, minutes = divmod(abs(total_minutes), 60)
    return f"{sign}{hours:02d}:{minutes:02d}"


def fill_zone_provenance(data: dict[str, Any], fields: dict[str, str]) -> dict[str, Any]:
    """Populate each companion tz field from its aware-datetime source field (R8).

    *fields* maps each timestamp field name to its companion provenance field
    (e.g. ``{"first_seen": "first_seen_original_tz"}``). For every pair: if
    *data* supplies an aware datetime under the source and does not already
    carry the companion, the source's original zone is recorded under the
    companion via :func:`zone_provenance`.

    A caller-supplied companion value is preserved, so a model round-trips
    through ``model_dump()`` (which emits the already-UTC datetime *and* the
    companion) without losing the original zone. When the source is naive or
    absent, no companion is written; the companion field is mandatory on the
    models, so recording cannot be skipped for a valid timestamp — conversion
    without recording fails validation (R8).
    """
    updated = dict(data)
    for source, companion in fields.items():
        if updated.get(companion) is not None:
            continue
        value = updated.get(source)
        if (
            isinstance(value, datetime)
            and value.tzinfo is not None
            and value.utcoffset() is not None
        ):
            updated[companion] = zone_provenance(value)
    return updated


def tier_for_confidence(confidence: float | None) -> OutputType:
    """Derive the R4 tier from a nullable confidence: present ⇒ probabilistic, absent ⇒ confirmed.

    This is THE single definition of the rule that a confidence score is the *mark* of
    probabilistic output — an entity or relationship carrying one is a provisional inference; its
    absence means confirmed, evidence-grounded fact (R4). Any code classifying a persisted row by
    its ``confidence`` column MUST call this instead of re-inlining ``confidence is not None``, so
    R4 correctness lives in exactly one place and cannot drift between call sites.

    Note this derives the tier of an entity/relationship *row* from its stored confidence. It is
    distinct from a Finding's tier, which is structural (separate ``findings`` vs
    ``probabilistic_findings`` tables), not inferred from a column.
    """
    return "probabilistic" if confidence is not None else "confirmed"


def validate_confidence(value: float | None) -> float | None:
    """Validate a confidence score's *range* only (0..1), if one is present.

    Does not guarantee a confidence is present — whether a value is required or
    forbidden depends on the emitting module's output_type and is enforced by
    :func:`core.contracts.module.validate_result`.
    """
    if value is None:
        return None
    if math.isnan(value) or math.isinf(value):
        raise ValueError("confidence must be a real number within [0, 1]")
    if not 0.0 <= value <= 1.0:
        raise ValueError("confidence must be within [0, 1]")
    return value
