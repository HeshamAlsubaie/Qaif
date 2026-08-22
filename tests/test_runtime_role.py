"""The runtime role (``qaif_app``) genuinely operates under least privilege.

These tests connect as the *configured application role* — a real authenticated
connection, NOT ``SET ROLE`` from the owner — and assert two things:

* the append-only custody and audit tables cannot be UPDATEd or DELETEd by the
  role the running platform actually uses (R3); and
* the same role still has the ordinary working set it needs (full DML on
  non-append-only tables), so a module that quietly needs more access than it
  should fails here, not at deployment.

This is what makes R5 meaningful: a privilege restriction only proves something
if the runtime connects as the restricted role rather than as the owner.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime

import pytest
from sqlalchemy import text
from sqlalchemy.engine import Engine
from sqlalchemy.exc import ProgrammingError


def _new_case_id(conn) -> int:
    return conn.execute(
        text(
            "INSERT INTO cases (case_number, title, classification, opened_at, opened_by) "
            "VALUES (:cn, 't', 'restricted', now(), 'tester') RETURNING id"
        ),
        {"cn": f"CASE-{uuid.uuid4().hex[:12]}"},
    ).scalar_one()


def _new_evidence_id(conn, case_id: int) -> int:
    return conn.execute(
        text(
            "INSERT INTO evidence "
            "(case_id, original_filename, evidence_type, sha256, size_bytes, storage_uri, "
            " acquired_at, acquired_at_original_tz, acquired_by) "
            "VALUES (:c, 'f', 'blob', :s, 1, 's3://b/k', now(), 'UTC', 'tester') RETURNING id"
        ),
        {"c": case_id, "s": "a" * 64},
    ).scalar_one()


def _new_custody_id(conn, case_id: int, evidence_id: int) -> int:
    return conn.execute(
        text(
            "INSERT INTO chain_of_custody "
            "(case_id, evidence_id, action, actor, recorded_at, prev_hash, entry_hash) "
            "VALUES (:c, :e, 'ACQUIRED', 'app', now(), :p, :h) RETURNING id"
        ),
        {"c": case_id, "e": evidence_id, "p": "0" * 64, "h": "1" * 64},
    ).scalar_one()


def _new_audit_id(conn) -> int:
    return conn.execute(
        text(
            "INSERT INTO audit_log (actor, action, target, occurred_at, occurred_at_original_tz) "
            "VALUES ('app', 'case.create', 'case:1', now(), 'UTC') RETURNING id"
        )
    ).scalar_one()


def test_runtime_connection_is_not_the_owner(app_engine: Engine) -> None:
    with app_engine.connect() as conn:
        current = conn.execute(text("SELECT current_user")).scalar_one()
    assert current == "qaif_app"


def test_app_role_cannot_update_custody(app_engine: Engine) -> None:
    conn = app_engine.connect()
    trans = conn.begin()
    try:
        case_id = _new_case_id(conn)
        evidence_id = _new_evidence_id(conn, case_id)
        coc_id = _new_custody_id(conn, case_id, evidence_id)
        with pytest.raises(ProgrammingError) as exc:
            conn.execute(
                text("UPDATE chain_of_custody SET actor = 'x' WHERE id = :i"), {"i": coc_id}
            )
        assert "permission denied" in str(exc.value).lower()
    finally:
        trans.rollback()
        conn.close()


def test_app_role_cannot_delete_custody(app_engine: Engine) -> None:
    conn = app_engine.connect()
    trans = conn.begin()
    try:
        case_id = _new_case_id(conn)
        evidence_id = _new_evidence_id(conn, case_id)
        coc_id = _new_custody_id(conn, case_id, evidence_id)
        with pytest.raises(ProgrammingError) as exc:
            conn.execute(text("DELETE FROM chain_of_custody WHERE id = :i"), {"i": coc_id})
        assert "permission denied" in str(exc.value).lower()
    finally:
        trans.rollback()
        conn.close()


def test_app_role_cannot_update_audit(app_engine: Engine) -> None:
    conn = app_engine.connect()
    trans = conn.begin()
    try:
        audit_id = _new_audit_id(conn)
        with pytest.raises(ProgrammingError) as exc:
            conn.execute(text("UPDATE audit_log SET actor = 'x' WHERE id = :i"), {"i": audit_id})
        assert "permission denied" in str(exc.value).lower()
    finally:
        trans.rollback()
        conn.close()


def test_app_role_cannot_delete_audit(app_engine: Engine) -> None:
    conn = app_engine.connect()
    trans = conn.begin()
    try:
        audit_id = _new_audit_id(conn)
        with pytest.raises(ProgrammingError) as exc:
            conn.execute(text("DELETE FROM audit_log WHERE id = :i"), {"i": audit_id})
        assert "permission denied" in str(exc.value).lower()
    finally:
        trans.rollback()
        conn.close()


def test_app_role_may_append_to_custody_and_audit(app_engine: Engine) -> None:
    # Append-only means append IS allowed: the runtime role keeps INSERT + SELECT.
    conn = app_engine.connect()
    trans = conn.begin()
    try:
        case_id = _new_case_id(conn)
        evidence_id = _new_evidence_id(conn, case_id)
        _new_custody_id(conn, case_id, evidence_id)
        _new_audit_id(conn)
        counts = conn.execute(
            text(
                "SELECT "
                "(SELECT count(*) FROM chain_of_custody WHERE evidence_id = :e), "
                "(SELECT count(*) FROM audit_log WHERE target = 'case:1')"
            ),
            {"e": evidence_id},
        ).one()
        assert counts[0] == 1
        assert counts[1] >= 1
    finally:
        trans.rollback()
        conn.close()


def test_app_role_has_full_dml_on_ordinary_tables(app_engine: Engine) -> None:
    # The runtime role must be able to do its normal work: full DML on the
    # non-append-only tables. Proven on `entities` (INSERT -> UPDATE -> DELETE).
    conn = app_engine.connect()
    trans = conn.begin()
    try:
        case_id = _new_case_id(conn)
        entity_id = conn.execute(
            text(
                "INSERT INTO entities "
                "(case_id, entity_type, value, normalized_value, first_seen, "
                " first_seen_original_tz, last_seen, last_seen_original_tz, source_module) "
                "VALUES (:c, 'IP', '1.2.3.4', '1.2.3.4', :t, 'UTC', :t, 'UTC', 'test.mod') "
                "RETURNING id"
            ),
            {"c": case_id, "t": datetime.now(UTC)},
        ).scalar_one()
        updated = conn.execute(
            text("UPDATE entities SET value = '5.6.7.8' WHERE id = :i"), {"i": entity_id}
        )
        assert updated.rowcount == 1
        deleted = conn.execute(text("DELETE FROM entities WHERE id = :i"), {"i": entity_id})
        assert deleted.rowcount == 1
    finally:
        trans.rollback()
        conn.close()
