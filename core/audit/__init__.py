"""Audit log (Layer 2): the append-only record of every state-changing action (R10).

Separate table, separate module, separate concern from chain of custody: audit
records *system use*, custody records *evidence handling*. Both are append-only,
enforced at the database level.
"""

from __future__ import annotations

from .log import record_audit
from .models import AuditLog

__all__ = [
    "AuditLog",
    "record_audit",
]
