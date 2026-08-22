"""Chain-of-custody hash chain and database-level append-only proofs (R3/R10).

Runs against a real PostgreSQL 16 database (see conftest). The append-only tests
exercise both independent controls: the trigger (proven against the table owner,
which has UPDATE/DELETE privilege yet is still blocked) and the privilege
revocation (proven against the application role ``qaif_app`` via ``SET ROLE``).

Tampering that verify_chain must catch is simulated by DISABLING the trigger
around a raw write — i.e. an out-of-band actor with direct database access, which
is exactly the threat model the hash chain (not the trigger) defends against.
"""

from __future__ import annotations

import sys
import time
import uuid
from datetime import UTC, datetime

import pytest
from sqlalchemy import func, select, text
from sqlalchemy.engine import Engine
from sqlalchemy.exc import DBAPIError, ProgrammingError
from sqlalchemy.orm import Session

from core.cases.models import Case
from core.db.models import Evidence
from core.evidence.custody import (
    append_custody_entry,
    canonical_content,
    compute_entry_hash,
    genesis_prev_hash,
    verify_chain,
)
from core.evidence.models import ChainOfCustody, CustodyAction

_COC_UPDATE_DELETE_TRIGGER = "trg_chain_of_custody_no_update_delete"


# --- helpers ---------------------------------------------------------------


def _make_case(session: Session) -> Case:
    case = Case(
        case_number=f"CASE-{uuid.uuid4().hex[:12]}",
        title="custody test",
        classification="restricted",
        opened_at=datetime.now(UTC),
        opened_by="tester",
    )
    session.add(case)
    session.flush()
    return case


def _make_evidence(session: Session, case_id: int) -> Evidence:
    evidence = Evidence(
        case_id=case_id,
        original_filename="ev.bin",
        evidence_type="blob",
        sha256="a" * 64,
        size_bytes=1,
        storage_uri="s3://bucket/key",
        storage_version_id="v1",
        acquired_at=datetime.now(UTC),
        acquired_at_original_tz="UTC",
        acquired_by="tester",
    )
    session.add(evidence)
    session.flush()
    return evidence


def _build_chain(session: Session, *, entries: int) -> tuple[int, int]:
    """Create a case + evidence and append *entries* custody events; return ids."""
    case = _make_case(session)
    evidence = _make_evidence(session, case.id)
    actions = list(CustodyAction)
    for i in range(entries):
        append_custody_entry(
            session,
            evidence_id=evidence.id,
            case_id=case.id,
            action=actions[i % len(actions)],
            actor=f"actor-{i}",
            details=None if i % 3 == 0 else f"detail {i}",
        )
    return case.id, evidence.id


def _custody_ids(session: Session, evidence_id: int) -> list[int]:
    return list(
        session.scalars(
            select(ChainOfCustody.id)
            .where(ChainOfCustody.evidence_id == evidence_id)
            .order_by(ChainOfCustody.id.asc())
        ).all()
    )


# --- genesis + clean chain -------------------------------------------------


def test_first_entry_uses_defined_genesis_not_null(db_session: Session) -> None:
    _case_id, evidence_id = _build_chain(db_session, entries=1)
    first = db_session.scalars(
        select(ChainOfCustody).where(ChainOfCustody.evidence_id == evidence_id)
    ).one()
    assert first.prev_hash == genesis_prev_hash(evidence_id)
    assert first.prev_hash is not None  # never NULL — no forgeable "first" slot


def test_verify_clean_chain_passes(db_session: Session) -> None:
    _case_id, evidence_id = _build_chain(db_session, entries=25)
    report = verify_chain(db_session, evidence_id)
    assert report.valid is True
    assert report.entries_checked == 25
    assert report.broken_index is None
    assert report.reason is None


def test_verify_empty_chain_is_valid_and_zero(db_session: Session) -> None:
    case = _make_case(db_session)
    evidence = _make_evidence(db_session, case.id)
    report = verify_chain(db_session, evidence.id)
    assert report.valid is True
    assert report.entries_checked == 0


# --- canonical serialization stability -------------------------------------


def test_canonical_serialization_reproduces_entry_hash(db_session: Session) -> None:
    _case_id, evidence_id = _build_chain(db_session, entries=3)
    db_session.expire_all()  # force a fresh read from the database
    entries = db_session.scalars(
        select(ChainOfCustody)
        .where(ChainOfCustody.evidence_id == evidence_id)
        .order_by(ChainOfCustody.id.asc())
    ).all()
    for entry in entries:
        recomputed = compute_entry_hash(
            entry.prev_hash,
            canonical_content(
                evidence_id=entry.evidence_id,
                case_id=entry.case_id,
                action=entry.action,
                actor=entry.actor,
                recorded_at=entry.recorded_at,
                details=entry.details,
            ),
        )
        assert recomputed == entry.entry_hash  # byte-for-byte reproducible


# --- tamper detection ------------------------------------------------------


def _disable_coc_trigger(session: Session) -> None:
    session.execute(
        text(f"ALTER TABLE chain_of_custody DISABLE TRIGGER {_COC_UPDATE_DELETE_TRIGGER}")
    )


def _enable_coc_trigger(session: Session) -> None:
    session.execute(
        text(f"ALTER TABLE chain_of_custody ENABLE TRIGGER {_COC_UPDATE_DELETE_TRIGGER}")
    )


def test_verify_detects_tampered_middle_entry_and_names_index(db_session: Session) -> None:
    _case_id, evidence_id = _build_chain(db_session, entries=7)
    ids = _custody_ids(db_session, evidence_id)
    middle_index = 3
    # Out-of-band tamper: change one field of a middle entry, bypassing the trigger.
    _disable_coc_trigger(db_session)
    db_session.execute(
        text("UPDATE chain_of_custody SET details = 'TAMPERED' WHERE id = :i"),
        {"i": ids[middle_index]},
    )
    _enable_coc_trigger(db_session)
    db_session.expire_all()

    report = verify_chain(db_session, evidence_id)
    assert report.valid is False
    assert report.broken_index == middle_index
    assert report.broken_entry_id == ids[middle_index]
    assert "entry_hash mismatch" in (report.reason or "")


def test_verify_detects_deleted_middle_entry_as_discontinuity(db_session: Session) -> None:
    _case_id, evidence_id = _build_chain(db_session, entries=7)
    ids = _custody_ids(db_session, evidence_id)
    deleted_index = 3
    _disable_coc_trigger(db_session)
    db_session.execute(
        text("DELETE FROM chain_of_custody WHERE id = :i"), {"i": ids[deleted_index]}
    )
    _enable_coc_trigger(db_session)
    db_session.expire_all()

    report = verify_chain(db_session, evidence_id)
    assert report.valid is False
    # The entry that FOLLOWED the deleted one now links to a missing predecessor.
    assert report.broken_index == deleted_index
    assert report.broken_entry_id == ids[deleted_index + 1]
    assert "discontinuity" in (report.reason or "")


def test_verify_detects_forged_prepended_entry(db_session: Session) -> None:
    case_id, evidence_id = _build_chain(db_session, entries=4)
    ids = _custody_ids(db_session, evidence_id)
    min_id = ids[0]

    # A forged entry, internally self-consistent (correct genesis + its own hash),
    # inserted with an id lower than the real first entry so it sorts first. INSERT
    # is permitted (append-only blocks only UPDATE/DELETE) — the hash chain, not
    # the trigger, is what exposes it.
    recorded = datetime.now(UTC)
    prev = genesis_prev_hash(evidence_id)
    forged_hash = compute_entry_hash(
        prev,
        canonical_content(
            evidence_id=evidence_id,
            case_id=case_id,
            action="ACQUIRED",
            actor="attacker",
            recorded_at=recorded,
            details="forged",
        ),
    )
    db_session.execute(
        text(
            "INSERT INTO chain_of_custody "
            "(id, case_id, evidence_id, action, actor, recorded_at, details, "
            " prev_hash, entry_hash) "
            "VALUES (:id, :c, :e, 'ACQUIRED', 'attacker', :r, 'forged', :p, :h)"
        ),
        {
            "id": min_id - 1,
            "c": case_id,
            "e": evidence_id,
            "r": recorded,
            "p": prev,
            "h": forged_hash,
        },
    )
    db_session.expire_all()

    report = verify_chain(db_session, evidence_id)
    assert report.valid is False
    # The forged entry (index 0) is self-consistent, but the real first entry
    # (now index 1) still points at the genesis, not the forged entry's hash.
    assert report.broken_index == 1
    assert report.broken_entry_id == min_id
    assert "discontinuity" in (report.reason or "")


def test_verify_passes_on_clean_chain_of_1000(db_session: Session) -> None:
    _case_id, evidence_id = _build_chain(db_session, entries=1000)
    start = time.perf_counter()
    report = verify_chain(db_session, evidence_id)
    elapsed = time.perf_counter() - start
    # Not linted as a print; surfaced with `pytest -s` for the operator's report.
    sys.stdout.write(f"\n[perf] verify_chain over 1000 entries: {elapsed:.4f}s\n")
    assert report.valid is True
    assert report.entries_checked == 1000


# --- append-only: trigger (owner) + revoke (application role) ---------------


def _seed_custody_row(conn) -> int:
    """Insert a case, evidence, and one custody row on *conn*; return the coc id."""
    case_id = conn.execute(
        text(
            "INSERT INTO cases (case_number, title, classification, opened_at, opened_by) "
            "VALUES (:cn, 't', 'restricted', now(), 'tester') RETURNING id"
        ),
        {"cn": f"CASE-{uuid.uuid4().hex[:12]}"},
    ).scalar_one()
    evidence_id = conn.execute(
        text(
            "INSERT INTO evidence "
            "(case_id, original_filename, evidence_type, sha256, size_bytes, storage_uri, "
            " acquired_at, acquired_at_original_tz, acquired_by) "
            "VALUES (:c, 'f', 'blob', :s, 1, 's3://b/k', now(), 'UTC', 'tester') RETURNING id"
        ),
        {"c": case_id, "s": "a" * 64},
    ).scalar_one()
    return conn.execute(
        text(
            "INSERT INTO chain_of_custody "
            "(case_id, evidence_id, action, actor, recorded_at, prev_hash, entry_hash) "
            "VALUES (:c, :e, 'ACQUIRED', 'tester', now(), :p, :h) RETURNING id"
        ),
        {"c": case_id, "e": evidence_id, "p": "0" * 64, "h": "1" * 64},
    ).scalar_one()


def test_custody_update_blocked_by_trigger_for_owner(migrated_engine: Engine) -> None:
    # The owner HAS update privilege; the trigger blocks it anyway (universal control).
    conn = migrated_engine.connect()
    trans = conn.begin()
    try:
        coc_id = _seed_custody_row(conn)
        with pytest.raises(DBAPIError) as exc:
            conn.execute(
                text("UPDATE chain_of_custody SET actor = 'x' WHERE id = :i"), {"i": coc_id}
            )
        assert "append-only" in str(exc.value).lower()
    finally:
        trans.rollback()
        conn.close()


def test_custody_delete_blocked_by_trigger_for_owner(migrated_engine: Engine) -> None:
    conn = migrated_engine.connect()
    trans = conn.begin()
    try:
        coc_id = _seed_custody_row(conn)
        with pytest.raises(DBAPIError) as exc:
            conn.execute(text("DELETE FROM chain_of_custody WHERE id = :i"), {"i": coc_id})
        assert "append-only" in str(exc.value).lower()
    finally:
        trans.rollback()
        conn.close()


def test_custody_update_denied_to_application_role(migrated_engine: Engine) -> None:
    # The application role cannot even attempt the mutation: UPDATE is revoked, so
    # permission is denied before the trigger is ever reached (the second,
    # independent control).
    conn = migrated_engine.connect()
    trans = conn.begin()
    try:
        coc_id = _seed_custody_row(conn)
        conn.execute(text("SET ROLE qaif_app"))
        with pytest.raises(ProgrammingError) as exc:
            conn.execute(
                text("UPDATE chain_of_custody SET actor = 'x' WHERE id = :i"), {"i": coc_id}
            )
        assert "permission denied" in str(exc.value).lower()
    finally:
        trans.rollback()
        conn.close()


def test_custody_delete_denied_to_application_role(migrated_engine: Engine) -> None:
    conn = migrated_engine.connect()
    trans = conn.begin()
    try:
        coc_id = _seed_custody_row(conn)
        conn.execute(text("SET ROLE qaif_app"))
        with pytest.raises(ProgrammingError) as exc:
            conn.execute(text("DELETE FROM chain_of_custody WHERE id = :i"), {"i": coc_id})
        assert "permission denied" in str(exc.value).lower()
    finally:
        trans.rollback()
        conn.close()


def test_application_role_may_insert_and_select_custody(migrated_engine: Engine) -> None:
    # Append-only means append IS allowed: the app role keeps INSERT + SELECT.
    conn = migrated_engine.connect()
    trans = conn.begin()
    try:
        case_id = conn.execute(
            text(
                "INSERT INTO cases (case_number, title, classification, opened_at, opened_by) "
                "VALUES (:cn, 't', 'restricted', now(), 'tester') RETURNING id"
            ),
            {"cn": f"CASE-{uuid.uuid4().hex[:12]}"},
        ).scalar_one()
        evidence_id = conn.execute(
            text(
                "INSERT INTO evidence "
                "(case_id, original_filename, evidence_type, sha256, size_bytes, storage_uri, "
                " acquired_at, acquired_at_original_tz, acquired_by) "
                "VALUES (:c, 'f', 'blob', :s, 1, 's3://b/k', now(), 'UTC', 'tester') RETURNING id"
            ),
            {"c": case_id, "s": "b" * 64},
        ).scalar_one()
        conn.execute(text("SET ROLE qaif_app"))
        conn.execute(
            text(
                "INSERT INTO chain_of_custody "
                "(case_id, evidence_id, action, actor, recorded_at, prev_hash, entry_hash) "
                "VALUES (:c, :e, 'ACCESSED', 'app', now(), :p, :h)"
            ),
            {"c": case_id, "e": evidence_id, "p": "0" * 64, "h": "2" * 64},
        )
        count = conn.execute(
            text("SELECT count(*) FROM chain_of_custody WHERE evidence_id = :e"),
            {"e": evidence_id},
        ).scalar_one()
        assert count == 1
    finally:
        trans.rollback()
        conn.close()


def test_ingest_produces_verifiable_chain_end_to_end(
    evidence_store, committing_session_factory, tmp_path
) -> None:
    # The ACQUIRED entry ingest writes is the genesis of a chain that verifies.
    from core.evidence.ingest import EvidenceIngestor

    ingestor = EvidenceIngestor(evidence_store, committing_session_factory)
    with committing_session_factory.begin() as session:
        case = _make_case(session)
        case_id = case.id
    content = b"payload-" + uuid.uuid4().bytes
    path = tmp_path / "ev.bin"
    path.write_bytes(content)

    result = ingestor.ingest(path, case_id=case_id, acquired_by="analyst", evidence_type="pcap")

    with committing_session_factory() as session:
        report = verify_chain(session, result.evidence_id)
        first = session.scalars(
            select(ChainOfCustody).where(ChainOfCustody.evidence_id == result.evidence_id)
        ).one()
        total = session.scalar(
            select(func.count())
            .select_from(ChainOfCustody)
            .where(ChainOfCustody.evidence_id == result.evidence_id)
        )
    assert report.valid is True
    assert total == 1
    assert first.action == CustodyAction.ACQUIRED.value
    assert first.prev_hash == genesis_prev_hash(result.evidence_id)
