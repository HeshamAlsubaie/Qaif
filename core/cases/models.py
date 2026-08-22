"""The Case root model (schema only) — the single case graph everything joins.

A ``Case`` is the top of the ownership tree: evidence, entities, relationships,
findings, and AI suggestions all carry a ``case_id`` pointing here. It shares
``core.db``'s metadata (this package depends on ``core.db``, never the reverse).

``opened_at`` / ``closed_at`` are recorded by the platform itself in UTC and so
carry no ``*_original_tz`` companion — R8's provenance requirement is about the
original zone of *ingested* data (evidence, entities, relationships, findings),
not platform-generated bookkeeping timestamps.
"""

from __future__ import annotations

from datetime import datetime
from enum import StrEnum

from sqlalchemy import BigInteger, Identity, String, Text, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column

from core.db.base import Base
from core.db.types import UtcDateTime


class CaseStatus(StrEnum):
    """Lifecycle states for a case. Stored as its string value."""

    OPEN = "open"
    CLOSED = "closed"


class Case(Base):
    """A single investigation. ``case_number`` is the human-facing unique key."""

    __tablename__ = "cases"

    id: Mapped[int] = mapped_column(BigInteger, Identity(), primary_key=True)
    case_number: Mapped[str] = mapped_column(String(128), nullable=False)
    title: Mapped[str] = mapped_column(Text, nullable=False)
    status: Mapped[str] = mapped_column(
        String(16), nullable=False, server_default=CaseStatus.OPEN.value
    )
    classification: Mapped[str] = mapped_column(String(64), nullable=False)
    opened_at: Mapped[datetime] = mapped_column(UtcDateTime, nullable=False)
    opened_by: Mapped[str] = mapped_column(String(255), nullable=False)
    closed_at: Mapped[datetime | None] = mapped_column(UtcDateTime, nullable=True)

    __table_args__ = (UniqueConstraint("case_number", name="uq_cases_case_number"),)
