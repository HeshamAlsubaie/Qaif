"""Recording audit entries — the one write path for the append-only audit log.

Layer 2 concern, no dependency on any layer above. Callers pass the actor and the
action they are about to perform (or just performed); this records it. There is no
update or delete path — the table forbids both at the database level (migration
``0004``) — so recording is the module's entire surface.
"""

from __future__ import annotations

from datetime import datetime

from sqlalchemy.orm import Session

from core.contracts.common import zone_provenance

from .models import AuditLog


def record_audit(
    session: Session,
    *,
    actor: str,
    action: str,
    target: str,
    case_id: int | None = None,
    request_id: str | None = None,
    ip_address: str | None = None,
    occurred_at: datetime | None = None,
    details: str | None = None,
) -> AuditLog:
    """Append one audit entry and return it (R10).

    ``occurred_at`` defaults to now in the recording host's local zone; its
    original zone is captured in ``occurred_at_original_tz`` (R8) before the value
    is normalized to UTC on write. The caller owns the transaction — the row
    persists only if that transaction commits — so an audit write can be made
    atomic with the state change it records.
    """
    if occurred_at is None:
        occurred_at = datetime.now().astimezone()

    entry = AuditLog(
        actor=actor,
        action=action,
        target=target,
        case_id=case_id,
        occurred_at=occurred_at,
        occurred_at_original_tz=zone_provenance(occurred_at),
        request_id=request_id,
        ip_address=ip_address,
        details=details,
    )
    session.add(entry)
    session.flush()
    return entry
