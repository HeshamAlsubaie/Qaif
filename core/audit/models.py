"""Audit-log model (schema only) — the append-only record of system *use* (R10).

This is deliberately a *separate concern* from chain of custody. Custody records
evidence *handling* (who touched which evidence item, hashed into a per-evidence
chain); audit records system *actions* (who did what in the platform, with which
request, from which address). The two are never merged: an audit row is not a
custody event and vice versa. Every state-changing action writes one audit row.

Append-only (R3-style) is enforced at the DATABASE level by migration
``0004_custody_chain_audit`` — the same trigger + privilege-revocation controls
that protect the custody log — because "the log of who did what" is worthless if
it can be quietly rewritten.

``occurred_at`` carries an R8 companion (``occurred_at_original_tz``): the audit
row is stamped on the machine that recorded the action, and the companion
preserves that machine's original zone before normalization to UTC, exactly as
ingested timestamps do. For a row stamped directly in UTC the companion is
``"UTC"``.
"""

from __future__ import annotations

from datetime import datetime

from sqlalchemy import BigInteger, ForeignKey, Identity, Index, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from core.db.base import Base
from core.db.types import UtcDateTime


class AuditLog(Base):
    """One append-only audit entry: actor, action, target, when, request, source."""

    __tablename__ = "audit_log"

    id: Mapped[int] = mapped_column(BigInteger, Identity(), primary_key=True)
    # Who performed the action (a user identity or service principal).
    actor: Mapped[str] = mapped_column(String(255), nullable=False)
    # What was done, e.g. "case.create", "evidence.export", "auth.login".
    action: Mapped[str] = mapped_column(String(128), nullable=False)
    # The object acted upon, e.g. "evidence:42" or "case:7" — a stable reference.
    target: Mapped[str] = mapped_column(String(255), nullable=False)
    # Optional structured link to the case the action concerned (R10 "on which
    # case"); nullable because system-wide actions (login, config) have no case.
    # RESTRICT so a case cannot be deleted while audit rows reference it.
    case_id: Mapped[int | None] = mapped_column(
        BigInteger, ForeignKey("cases.id", ondelete="RESTRICT"), nullable=True
    )
    occurred_at: Mapped[datetime] = mapped_column(UtcDateTime, nullable=False)
    occurred_at_original_tz: Mapped[str] = mapped_column(String(64), nullable=False)
    # Correlates the action with the request that caused it; null for internal jobs.
    request_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    # Source IP as text (IPv4 or IPv6, max 45 chars); null when there is no
    # network origin. Stored as a string so it round-trips verbatim and stays
    # portable — format validation belongs to the request layer that supplies it.
    ip_address: Mapped[str | None] = mapped_column(String(45), nullable=True)
    # Optional free-form context (never a substitute for the structured columns).
    details: Mapped[str | None] = mapped_column(Text, nullable=True)

    __table_args__ = (
        Index("ix_audit_log_occurred_at", "occurred_at"),
        Index("ix_audit_log_case_id", "case_id"),
    )
