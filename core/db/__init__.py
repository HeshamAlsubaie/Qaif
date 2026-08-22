"""QAIF relational store: declarative models, custom types, and engine helpers.

The ``Case`` root lives in ``core.cases.models`` (it is the case-management
domain surface) but shares this package's :class:`~core.db.base.Base`. To load
the *whole* schema onto ``Base.metadata`` — for Alembic or ``create_all`` — both
``core.db.models`` and ``core.cases.models`` must be imported; the Alembic
``env.py`` and the test fixtures do exactly that. ``core.db`` deliberately does
not import ``core.cases`` here, to keep the dependency arrow pointing one way
(cases → db) and avoid an import cycle.
"""

from __future__ import annotations

from core.db.base import Base
from core.db.models import (
    AiSuggestion,
    Entity,
    Evidence,
    Finding,
    ProbabilisticFinding,
    Relationship,
)
from core.db.session import database_url, engine_from_url, session_factory
from core.db.types import UtcDateTime

__all__ = [
    "AiSuggestion",
    "Base",
    "Entity",
    "Evidence",
    "Finding",
    "ProbabilisticFinding",
    "Relationship",
    "UtcDateTime",
    "database_url",
    "engine_from_url",
    "session_factory",
]
