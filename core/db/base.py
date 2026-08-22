"""Declarative base and shared metadata for the QAIF relational schema.

Every ORM model in ``core.db`` and ``core.cases`` inherits from :class:`Base`
so they share one ``MetaData`` — Alembic and cross-table foreign keys need a
single registry. A deterministic naming convention is set so constraint and
index names are stable and reproducible (a hand-written migration must be able
to name and later drop exactly what the models declare).
"""

from __future__ import annotations

from sqlalchemy import MetaData
from sqlalchemy.orm import DeclarativeBase

# Stable names for auto-generated constraints/indexes. Explicit per-constraint
# names in the models take precedence; this covers primary and foreign keys.
NAMING_CONVENTION = {
    "ix": "ix_%(table_name)s_%(column_0_name)s",
    "uq": "uq_%(table_name)s_%(column_0_name)s",
    "ck": "ck_%(table_name)s_%(constraint_name)s",
    "fk": "fk_%(table_name)s_%(column_0_name)s_%(referred_table_name)s",
    "pk": "pk_%(table_name)s",
}


class Base(DeclarativeBase):
    """Shared declarative base. All tables live in one metadata registry."""

    metadata = MetaData(naming_convention=NAMING_CONVENTION)
