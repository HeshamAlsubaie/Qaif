"""Custom SQLAlchemy column types enforcing forensic timestamp rules (R8).

``UtcDateTime`` is the only datetime type used in the schema. It maps to
PostgreSQL ``TIMESTAMP WITH TIME ZONE`` and, at the persistence boundary:

* **rejects naive datetimes** — a datetime with no offset carries an unknown
  wall-clock time; silently assuming a zone is exactly the R8 failure mode. A
  Postgres ``timestamptz`` column cannot make this distinction on its own (it
  interprets a naive literal in the session's ``TimeZone``), so the guard lives
  in the column type, where every timestamp column inherits it uniformly.
* **stores UTC** — an aware value in any zone is converted to the same instant
  in UTC before it is bound. The original zone is preserved separately, in the
  ``*_original_tz`` companion columns (R8), never inside this type.
* **returns UTC** — values read back are always UTC-aware regardless of the
  session ``TimeZone``.
"""

from __future__ import annotations

from datetime import UTC, datetime

from sqlalchemy import DateTime
from sqlalchemy.engine.interfaces import Dialect
from sqlalchemy.types import TypeDecorator


class UtcDateTime(TypeDecorator[datetime]):
    """``TIMESTAMP WITH TIME ZONE`` that rejects naive input and normalizes UTC."""

    impl = DateTime(timezone=True)
    cache_ok = True

    def process_bind_param(self, value: datetime | None, dialect: Dialect) -> datetime | None:
        """Reject naive datetimes (R8); convert aware datetimes to UTC."""
        if value is None:
            return None
        if not isinstance(value, datetime):
            raise TypeError(f"expected datetime, got {type(value).__name__}")
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("naive datetime rejected; timestamps must be timezone-aware (R8)")
        return value.astimezone(UTC)

    def process_result_value(self, value: datetime | None, dialect: Dialect) -> datetime | None:
        """Return the stored instant as a UTC-aware datetime."""
        if value is None:
            return None
        if value.tzinfo is None:
            return value.replace(tzinfo=UTC)
        return value.astimezone(UTC)
