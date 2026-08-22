"""Audit log: recording, R8 companion, and database-level append-only (R3/R10).

Runs against a real PostgreSQL 16 database. The append-only proofs mirror the
custody ones: the trigger is proven against the owner (which holds the privilege
yet is blocked), and the revoke is proven against the application role.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta, timezone

import pytest
from sqlalchemy import select, text
from sqlalchemy.engine import Engine
from sqlalchemy.exc import DBAPIError, ProgrammingError
from sqlalchemy.orm import Session

from core.audit import record_audit
from core.audit.models import AuditLog


def test_record_audit_persists_all_fields(db_session: Session) -> None:
    entry = record_audit(
        db_session,
        actor="analyst",
        action="evidence.export",
        target="evidence:42",
        request_id="req-abc",
        ip_address="203.0.113.7",
    )
    db_session.expire_all()
    stored = db_session.get(AuditLog, entry.id)
    assert stored is not None
    assert stored.actor == "analyst"
    assert stored.action == "evidence.export"
    assert stored.target == "evidence:42"
    assert stored.request_id == "req-abc"
    assert stored.ip_address == "203.0.113.7"
    assert stored.occurred_at.utcoffset() == timedelta(0)  # normalized to UTC


def test_record_audit_captures_r8_zone_companion(db_session: Session) -> None:
    # An action stamped at +03:00 is stored in UTC, with +03:00 kept as provenance.
    occurred = datetime(2024, 1, 1, 15, 0, 0, tzinfo=timezone(timedelta(hours=3)))
    entry = record_audit(
        db_session,
        actor="analyst",
        action="case.open",
        target="case:1",
        occurred_at=occurred,
    )
    db_session.expire_all()
    stored = db_session.get(AuditLog, entry.id)
    assert stored is not None
    assert stored.occurred_at == datetime(2024, 1, 1, 12, 0, 0, tzinfo=UTC)
    assert stored.occurred_at_original_tz == "+03:00"


def test_record_audit_utc_companion_is_utc(db_session: Session) -> None:
    entry = record_audit(
        db_session,
        actor="system",
        action="auth.login",
        target="user:9",
        occurred_at=datetime.now(UTC),
    )
    assert entry.occurred_at_original_tz == "UTC"


def test_record_audit_allows_null_request_and_ip(db_session: Session) -> None:
    entry = record_audit(db_session, actor="job", action="retention.sweep", target="system")
    db_session.expire_all()
    stored = db_session.get(AuditLog, entry.id)
    assert stored is not None
    assert stored.request_id is None
    assert stored.ip_address is None


# --- append-only: trigger (owner) + revoke (application role) ---------------


def _seed_audit_row(conn) -> int:
    return conn.execute(
        text(
            "INSERT INTO audit_log (actor, action, target, occurred_at, occurred_at_original_tz) "
            "VALUES ('tester', 'case.create', 'case:1', now(), 'UTC') RETURNING id"
        )
    ).scalar_one()


def test_audit_update_blocked_by_trigger_for_owner(migrated_engine: Engine) -> None:
    conn = migrated_engine.connect()
    trans = conn.begin()
    try:
        audit_id = _seed_audit_row(conn)
        with pytest.raises(DBAPIError) as exc:
            conn.execute(text("UPDATE audit_log SET actor = 'x' WHERE id = :i"), {"i": audit_id})
        assert "append-only" in str(exc.value).lower()
    finally:
        trans.rollback()
        conn.close()


def test_audit_delete_blocked_by_trigger_for_owner(migrated_engine: Engine) -> None:
    conn = migrated_engine.connect()
    trans = conn.begin()
    try:
        audit_id = _seed_audit_row(conn)
        with pytest.raises(DBAPIError) as exc:
            conn.execute(text("DELETE FROM audit_log WHERE id = :i"), {"i": audit_id})
        assert "append-only" in str(exc.value).lower()
    finally:
        trans.rollback()
        conn.close()


def test_audit_update_denied_to_application_role(migrated_engine: Engine) -> None:
    conn = migrated_engine.connect()
    trans = conn.begin()
    try:
        audit_id = _seed_audit_row(conn)
        conn.execute(text("SET ROLE qaif_app"))
        with pytest.raises(ProgrammingError) as exc:
            conn.execute(text("UPDATE audit_log SET actor = 'x' WHERE id = :i"), {"i": audit_id})
        assert "permission denied" in str(exc.value).lower()
    finally:
        trans.rollback()
        conn.close()


def test_audit_delete_denied_to_application_role(migrated_engine: Engine) -> None:
    conn = migrated_engine.connect()
    trans = conn.begin()
    try:
        audit_id = _seed_audit_row(conn)
        conn.execute(text("SET ROLE qaif_app"))
        with pytest.raises(ProgrammingError) as exc:
            conn.execute(text("DELETE FROM audit_log WHERE id = :i"), {"i": audit_id})
        assert "permission denied" in str(exc.value).lower()
    finally:
        trans.rollback()
        conn.close()


def test_application_role_may_insert_and_select_audit(migrated_engine: Engine) -> None:
    conn = migrated_engine.connect()
    trans = conn.begin()
    try:
        conn.execute(text("SET ROLE qaif_app"))
        conn.execute(
            text(
                "INSERT INTO audit_log "
                "(actor, action, target, occurred_at, occurred_at_original_tz) "
                "VALUES ('app', 'case.view', 'case:2', now(), 'UTC')"
            )
        )
        count = conn.execute(
            text("SELECT count(*) FROM audit_log WHERE target = 'case:2'")
        ).scalar_one()
        assert count == 1
    finally:
        trans.rollback()
        conn.close()


def test_audit_table_is_separate_from_custody() -> None:
    # A schema-level guard that the two concerns are not merged into one table.
    assert AuditLog.__tablename__ == "audit_log"
    columns = set(AuditLog.__table__.columns.keys())
    # Audit has no evidence hash-chain fields; those belong to custody alone.
    assert {"prev_hash", "entry_hash", "evidence_id"}.isdisjoint(columns)
    assert {"actor", "action", "target", "occurred_at"} <= columns


def test_audit_case_fk_restrict_blocks_case_delete(db_session: Session) -> None:
    from core.cases.models import Case

    case = Case(
        case_number=f"CASE-{uuid.uuid4().hex[:12]}",
        title="audit fk",
        classification="restricted",
        opened_at=datetime.now(UTC),
        opened_by="tester",
    )
    db_session.add(case)
    db_session.flush()
    record_audit(db_session, actor="a", action="case.open", target="case", case_id=case.id)
    db_session.flush()

    db_session.delete(case)
    from sqlalchemy.exc import IntegrityError

    with pytest.raises(IntegrityError):
        db_session.flush()


def test_audit_rows_ordered_by_occurred_at_query(db_session: Session) -> None:
    # Sanity that the index target column is usable for the log's natural ordering.
    base = datetime(2024, 1, 1, tzinfo=UTC)
    for i in range(3):
        record_audit(
            db_session,
            actor="a",
            action="x",
            target=f"t:{i}",
            occurred_at=base + timedelta(minutes=i),
        )
    rows = db_session.scalars(
        select(AuditLog).where(AuditLog.action == "x").order_by(AuditLog.occurred_at.asc())
    ).all()
    assert [r.target for r in rows] == ["t:0", "t:1", "t:2"]
