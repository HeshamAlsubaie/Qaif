"""Database-level constraint proofs for the QAIF relational schema.

Every test here runs against a real PostgreSQL 16 database (see conftest); the
constraints proven are enforced by the database, not by application code.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta, timezone

import pytest
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError, StatementError
from sqlalchemy.orm import Session

from core.cases.models import Case
from core.db.models import (
    AiSuggestion,
    Entity,
    Evidence,
    Finding,
    ProbabilisticFinding,
)

UTC_TS = datetime(2024, 1, 1, 12, 0, 0, tzinfo=UTC)
NAIVE_TS = datetime(2024, 1, 1, 12, 0, 0)  # noqa: DTZ001 (intentionally naive)


def _insert(session: Session, model, base: dict[str, object], over: dict[str, object]):
    base.update(over)
    row = model(**base)
    session.add(row)
    session.flush()
    return row


def make_case(session: Session, **over: object) -> Case:
    base = {
        "case_number": "CASE-1",
        "title": "Test case",
        "classification": "restricted",
        "opened_at": UTC_TS,
        "opened_by": "analyst",
    }
    return _insert(session, Case, base, over)


def make_evidence(session: Session, case_id: int, **over: object) -> Evidence:
    base = {
        "case_id": case_id,
        "original_filename": "capture.pcap",
        "evidence_type": "pcap",
        "sha256": "a" * 64,
        "size_bytes": 1024,
        "storage_uri": "minio://evidence/capture.pcap",
        "acquired_at": UTC_TS,
        "acquired_at_original_tz": "UTC",
        "acquired_by": "analyst",
    }
    return _insert(session, Evidence, base, over)


def make_entity(session: Session, case_id: int, **over: object) -> Entity:
    base = {
        "case_id": case_id,
        "entity_type": "IP",
        "value": "1.2.3.4",
        "normalized_value": "1.2.3.4",
        "first_seen": UTC_TS,
        "first_seen_original_tz": "UTC",
        "last_seen": UTC_TS,
        "last_seen_original_tz": "UTC",
        "source_module": "network.zeek",
    }
    return _insert(session, Entity, base, over)


def make_probabilistic(session: Session, case_id: int, evidence_id: int, **over: object):
    base = {
        "case_id": case_id,
        "evidence_id": evidence_id,
        "module_id": "analysis.classifier",
        "severity": "medium",
        "title": "Possible beaconing",
        "description": "Regular outbound intervals observed.",
        "observed_at": UTC_TS,
        "observed_at_original_tz": "UTC",
        "confidence": 0.7,
        "method_description": "interval analysis",
        "limitations": "misses jittered beacons",
    }
    return _insert(session, ProbabilisticFinding, base, over)


def make_ai_suggestion(session: Session, case_id: int, **over: object) -> AiSuggestion:
    base = {
        "case_id": case_id,
        "prompt_hash": "deadbeef",
        "output_text": "Consider correlating host A with wallet B.",
        "cited_evidence_ids": [1, 2],
        "model_name": "claude",
        "model_version": "opus-4.8",
        "created_at": UTC_TS,
        "status": "pending",
    }
    return _insert(session, AiSuggestion, base, over)


# --- R4 / R6: confirmed vs probabilistic separation ------------------------


def test_findings_table_has_no_confidence_column() -> None:
    assert "confidence" not in Finding.__table__.columns
    # The distinguishing probabilistic fields live only on the other table.
    for column in ("confidence", "method_description", "limitations"):
        assert column not in Finding.__table__.columns
        assert column in ProbabilisticFinding.__table__.columns


def test_probabilistic_payload_cannot_be_constructed_on_findings() -> None:
    with pytest.raises(TypeError):
        Finding(confidence=0.5)  # type: ignore[call-arg]


def test_both_finding_tables_carry_observed_at_and_tz_companion() -> None:
    for table in (Finding.__table__, ProbabilisticFinding.__table__):
        assert not table.c.observed_at.nullable
        assert not table.c.observed_at_original_tz.nullable


def test_probabilistic_confidence_below_zero_rejected(db_session: Session) -> None:
    case = make_case(db_session)
    ev = make_evidence(db_session, case.id)
    with pytest.raises(IntegrityError):
        make_probabilistic(db_session, case.id, ev.id, confidence=-0.1)


def test_probabilistic_confidence_above_one_rejected(db_session: Session) -> None:
    case = make_case(db_session)
    ev = make_evidence(db_session, case.id)
    with pytest.raises(IntegrityError):
        make_probabilistic(db_session, case.id, ev.id, confidence=1.5)


def test_probabilistic_empty_method_description_rejected(db_session: Session) -> None:
    case = make_case(db_session)
    ev = make_evidence(db_session, case.id)
    with pytest.raises(IntegrityError):
        make_probabilistic(db_session, case.id, ev.id, method_description="   ")


def test_probabilistic_empty_limitations_rejected(db_session: Session) -> None:
    case = make_case(db_session)
    ev = make_evidence(db_session, case.id)
    with pytest.raises(IntegrityError):
        make_probabilistic(db_session, case.id, ev.id, limitations="")


def test_probabilistic_valid_row_accepted(db_session: Session) -> None:
    case = make_case(db_session)
    ev = make_evidence(db_session, case.id)
    row = make_probabilistic(db_session, case.id, ev.id, confidence=0.42)
    assert row.id is not None


# --- entities.confidence range ---------------------------------------------


def test_entity_confidence_out_of_range_rejected(db_session: Session) -> None:
    case = make_case(db_session)
    with pytest.raises(IntegrityError):
        make_entity(db_session, case.id, confidence=1.5)


def test_entity_null_confidence_allowed(db_session: Session) -> None:
    case = make_case(db_session)
    entity = make_entity(db_session, case.id, confidence=None)
    assert entity.confidence is None


def test_entity_in_range_confidence_allowed(db_session: Session) -> None:
    case = make_case(db_session)
    entity = make_entity(db_session, case.id, confidence=0.5)
    assert entity.confidence == 0.5


# --- R6: AI suggestion citation + reviewer rules ---------------------------


def test_ai_suggestion_empty_citations_rejected(db_session: Session) -> None:
    case = make_case(db_session)
    with pytest.raises(IntegrityError):
        make_ai_suggestion(db_session, case.id, cited_evidence_ids=[])


def test_ai_suggestion_pending_needs_no_reviewer(db_session: Session) -> None:
    case = make_case(db_session)
    row = make_ai_suggestion(db_session, case.id, status="pending")
    assert row.reviewed_by is None


def test_ai_suggestion_non_pending_without_reviewer_rejected(db_session: Session) -> None:
    case = make_case(db_session)
    with pytest.raises(IntegrityError):
        make_ai_suggestion(db_session, case.id, status="accepted", reviewed_by=None)


def test_ai_suggestion_accepted_with_reviewer_allowed(db_session: Session) -> None:
    case = make_case(db_session)
    row = make_ai_suggestion(
        db_session,
        case.id,
        status="accepted",
        reviewed_by="lead-analyst",
        reviewed_at=UTC_TS,
    )
    assert row.status == "accepted"


def test_ai_suggestion_invalid_status_rejected(db_session: Session) -> None:
    case = make_case(db_session)
    with pytest.raises(IntegrityError):
        make_ai_suggestion(
            db_session,
            case.id,
            status="maybe",
            reviewed_by="x",
            reviewed_at=UTC_TS,
        )


# --- R8: timestamps -------------------------------------------------------


def test_naive_datetime_insert_rejected(db_session: Session) -> None:
    case = make_case(db_session)
    with pytest.raises((StatementError, ValueError)):
        make_entity(db_session, case.id, first_seen=NAIVE_TS)


def test_non_utc_timestamp_stored_and_returned_as_utc(db_session: Session) -> None:
    case = make_case(db_session)
    plus_three = datetime(2024, 1, 1, 15, 0, 0, tzinfo=timezone(timedelta(hours=3)))
    entity = make_entity(
        db_session,
        case.id,
        first_seen=plus_three,
        first_seen_original_tz="+03:00",
    )
    db_session.expire_all()
    stored = db_session.execute(
        select(Entity.first_seen, Entity.first_seen_original_tz).where(Entity.id == entity.id)
    ).one()
    assert stored.first_seen == UTC_TS  # same instant, normalized to UTC
    assert stored.first_seen.utcoffset() == timedelta(0)
    assert stored.first_seen_original_tz == "+03:00"  # provenance retained


# --- Custody: deleting a case with evidence must fail ----------------------


def test_delete_case_with_evidence_fails(db_session: Session) -> None:
    case = make_case(db_session)
    make_evidence(db_session, case.id)
    db_session.delete(case)
    with pytest.raises(IntegrityError):
        db_session.flush()


def test_delete_case_with_entity_fails(db_session: Session) -> None:
    case = make_case(db_session)
    make_entity(db_session, case.id)
    db_session.delete(case)
    with pytest.raises(IntegrityError):
        db_session.flush()
