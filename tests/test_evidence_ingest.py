"""Tests for core.evidence.ingest — the transactional acquisition pipeline.

Runs against real MinIO + PostgreSQL. Each test uses a fresh case and unique
file content, so committed rows never collide across tests.
"""

from __future__ import annotations

import hashlib
import uuid
from datetime import UTC, datetime, timedelta, timezone

import pytest
from sqlalchemy import func, select

from core.cases.models import Case
from core.db.models import Evidence
from core.evidence import ingest as ingest_module
from core.evidence.ingest import EvidenceAcquired, EvidenceIngestor
from core.evidence.models import ChainOfCustody


def _new_case(session_factory) -> int:
    with session_factory.begin() as session:
        case = Case(
            case_number=f"CASE-{uuid.uuid4().hex[:12]}",
            title="ingest test",
            classification="restricted",
            opened_at=datetime.now(UTC),
            opened_by="tester",
        )
        session.add(case)
        session.flush()
        return case.id


def _write_file(tmp_path, name="ev.bin") -> tuple[object, bytes]:
    content = b"payload-" + uuid.uuid4().bytes
    path = tmp_path / name
    path.write_bytes(content)
    return path, content


def _custody_rows(session_factory, evidence_id):
    with session_factory() as session:
        return session.scalars(
            select(ChainOfCustody).where(ChainOfCustody.evidence_id == evidence_id)
        ).all()


def _evidence_count(session_factory, *, case_id, sha256) -> int:
    with session_factory() as session:
        return session.scalar(
            select(func.count())
            .select_from(Evidence)
            .where(Evidence.case_id == case_id, Evidence.sha256 == sha256)
        )


def test_ingest_creates_evidence_and_custody(evidence_store, committing_session_factory, tmp_path):
    events: list[EvidenceAcquired] = []
    ingestor = EvidenceIngestor(evidence_store, committing_session_factory, emit=events.append)
    case_id = _new_case(committing_session_factory)
    path, content = _write_file(tmp_path)

    result = ingestor.ingest(path, case_id=case_id, acquired_by="analyst", evidence_type="pcap")

    assert result.created is True
    assert result.sha256 == hashlib.sha256(content).hexdigest()
    with committing_session_factory() as session:
        evidence = session.get(Evidence, result.evidence_id)
        assert evidence.sha256 == result.sha256
        assert evidence.storage_uri == result.storage_uri
        assert evidence.acquired_by == "analyst"
        assert evidence.size_bytes == len(content)
        assert evidence.acquired_at_original_tz  # R8 companion populated
        assert evidence.storage_version_id  # acquired version pinned
    custody = _custody_rows(committing_session_factory, result.evidence_id)
    assert len(custody) == 1
    assert custody[0].action == "ACQUIRED"
    assert custody[0].actor == "analyst"
    # Event emitted after commit.
    assert len(events) == 1
    assert events[0].evidence_id == result.evidence_id
    assert events[0].created is True


def test_same_file_same_case_is_idempotent_one_row_two_custody(
    evidence_store, committing_session_factory, tmp_path
):
    ingestor = EvidenceIngestor(evidence_store, committing_session_factory)
    case_id = _new_case(committing_session_factory)
    path, content = _write_file(tmp_path)

    first = ingestor.ingest(path, case_id=case_id, acquired_by="a", evidence_type="pcap")
    second = ingestor.ingest(path, case_id=case_id, acquired_by="b", evidence_type="pcap")

    assert first.evidence_id == second.evidence_id
    assert first.created is True
    assert second.created is False
    assert _evidence_count(committing_session_factory, case_id=case_id, sha256=first.sha256) == 1
    assert len(_custody_rows(committing_session_factory, first.evidence_id)) == 2


def test_same_file_two_cases_yields_two_rows(evidence_store, committing_session_factory, tmp_path):
    ingestor = EvidenceIngestor(evidence_store, committing_session_factory)
    case_a = _new_case(committing_session_factory)
    case_b = _new_case(committing_session_factory)
    path, _ = _write_file(tmp_path)

    ra = ingestor.ingest(path, case_id=case_a, acquired_by="a", evidence_type="pcap")
    rb = ingestor.ingest(path, case_id=case_b, acquired_by="b", evidence_type="pcap")

    assert ra.evidence_id != rb.evidence_id
    assert ra.sha256 == rb.sha256  # same bytes
    assert ra.created is True
    assert rb.created is True
    assert _evidence_count(committing_session_factory, case_id=case_a, sha256=ra.sha256) == 1
    assert _evidence_count(committing_session_factory, case_id=case_b, sha256=rb.sha256) == 1


def test_failed_custody_write_rolls_back_evidence_row(
    evidence_store, committing_session_factory, tmp_path, monkeypatch
):
    def _boom(*_args, **_kwargs):
        raise RuntimeError("custody write failed")

    monkeypatch.setattr(ingest_module, "_write_acquired_custody", _boom)
    ingestor = EvidenceIngestor(evidence_store, committing_session_factory)
    case_id = _new_case(committing_session_factory)
    path, content = _write_file(tmp_path)
    sha = hashlib.sha256(content).hexdigest()

    with pytest.raises(RuntimeError, match="custody write failed"):
        ingestor.ingest(path, case_id=case_id, acquired_by="a", evidence_type="pcap")

    # Evidence with no custody origin is a broken chain — it must not persist.
    assert _evidence_count(committing_session_factory, case_id=case_id, sha256=sha) == 0


def test_original_timezone_is_caller_supplied_not_inferred(
    evidence_store, committing_session_factory, tmp_path
):
    ingestor = EvidenceIngestor(evidence_store, committing_session_factory)
    case_id = _new_case(committing_session_factory)
    path, _ = _write_file(tmp_path)
    # Acquisition happened at +03:00; the source system's own clock ran in UTC.
    acquired_at = datetime(2024, 1, 1, 15, 0, 0, tzinfo=timezone(timedelta(hours=3)))

    result = ingestor.ingest(
        path,
        case_id=case_id,
        acquired_by="a",
        evidence_type="log",
        original_timezone="UTC",
        acquired_at=acquired_at,
    )

    with committing_session_factory() as session:
        evidence = session.get(Evidence, result.evidence_id)
        assert evidence.acquired_at_original_tz == "+03:00"  # from the acquisition clock
        assert evidence.original_timezone == "UTC"  # caller-supplied source clock
        assert evidence.acquired_at == datetime(2024, 1, 1, 12, 0, 0, tzinfo=UTC)


def test_ingest_then_get_verified_copy_roundtrips(
    evidence_store, committing_session_factory, tmp_path
):
    ingestor = EvidenceIngestor(evidence_store, committing_session_factory)
    case_id = _new_case(committing_session_factory)
    path, content = _write_file(tmp_path)
    result = ingestor.ingest(path, case_id=case_id, acquired_by="a", evidence_type="pcap")

    copy = evidence_store.get_verified_copy(result.evidence_id, tmp_path / "wd")
    assert copy.read_bytes() == content
