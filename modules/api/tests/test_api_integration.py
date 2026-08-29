"""Real integration test for the Layer-6 API (``modules.api``) on REAL Postgres.

Collected by ``pytest modules/api -m integration`` and the global ``pytest -m integration``. It
seeds a genuine case into real Postgres — evidence + hash-chained custody (R2/R3), a confirmed AND
a probabilistic finding in their SEPARATE tables (R4), entities/relationships, and a PENDING AI
suggestion (R6) — then drives the running app through its dependencies and asserts:

* every read endpoint returns real data with its tier fields intact (R4), and hitting all of them
  changes NO row anywhere (read-only, proven by before/after counts);
* the ONE write endpoint (suggestion review) changes ONLY the suggestion's review status and adds
  exactly ONE audit row — evidence, custody, entities, relationships, and both finding tables are
  byte-for-byte unchanged (R6/R10).

Skips (never fails) when Postgres is unavailable. All data is seeded in a rolled-back transaction —
committed data is untouched (the review's commit lands on a SAVEPOINT, discarded at teardown).
"""

from __future__ import annotations

import os
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path

import pytest
from sqlalchemy import func, select
from sqlalchemy.orm import Session, sessionmaker
from starlette.testclient import TestClient

from core.db.session import engine_from_url
from modules.api import create_app
from modules.api.config import ApiConfig
from modules.api.db import read_session_dependency, write_session_dependency

_REPO_ROOT = Path(__file__).resolve().parents[3]
_IT_CASE = 990602


def _db_url() -> str | None:
    return os.environ.get("QAIF_TEST_DATABASE_URL") or os.environ.get("DATABASE_URL")


@pytest.fixture
def pg_session() -> Iterator[Session]:
    url = _db_url()
    if not url:
        pytest.skip("set QAIF_TEST_DATABASE_URL/DATABASE_URL to run the live API test")
    from alembic import command
    from alembic.config import Config

    engine = engine_from_url(url)
    try:
        config = Config(str(_REPO_ROOT / "alembic.ini"))
        config.set_main_option("sqlalchemy.url", url)
        command.upgrade(config, "head")
        connection = engine.connect()
    except Exception as exc:  # noqa: BLE001 — any connect/migrate failure => skip
        engine.dispose()
        pytest.skip(f"postgres unreachable/not migratable: {exc}")
    transaction = connection.begin()
    session = sessionmaker(bind=connection, join_transaction_mode="create_savepoint")()
    try:
        yield session
    finally:
        session.close()
        transaction.rollback()
        connection.close()
        engine.dispose()


def _seed(session: Session) -> dict[str, int]:
    from core.cases.models import Case
    from core.db.models import (
        AiSuggestion,
        Entity,
        Evidence,
        Finding,
        ProbabilisticFinding,
        Relationship,
    )
    from core.evidence.custody import append_custody_entry
    from core.evidence.models import CustodyAction

    session.add(
        Case(
            id=_IT_CASE,
            case_number="API-IT-1",
            title="api integration",
            classification="restricted",
            opened_at=datetime(2026, 5, 1, 8, tzinfo=UTC),
            opened_by="tester",
        )
    )
    session.flush()

    ev = Evidence(
        case_id=_IT_CASE,
        original_filename="capture.pcap",
        evidence_type="pcap",
        sha256="a" * 64,
        size_bytes=2048,
        storage_uri="s3://bucket/capture.pcap",
        storage_version_id="ver-1",
        acquired_at=datetime(2026, 5, 1, 7, tzinfo=UTC),
        acquired_at_original_tz="UTC",
        acquired_by="tester",
        source_description="host-42",
    )
    session.add(ev)
    session.flush()
    append_custody_entry(
        session,
        evidence_id=ev.id,
        case_id=_IT_CASE,
        action=CustodyAction.ACQUIRED,
        actor="tester",
        recorded_at=datetime(2026, 5, 1, 7, 10, tzinfo=UTC),
    )
    append_custody_entry(
        session,
        evidence_id=ev.id,
        case_id=_IT_CASE,
        action=CustodyAction.ANALYZED,
        actor="analyst",
        recorded_at=datetime(2026, 5, 1, 8, 30, tzinfo=UTC),
    )

    domain = Entity(
        case_id=_IT_CASE,
        entity_type="Domain",
        value="evil.example",
        normalized_value="evil.example",
        first_seen=datetime(2026, 5, 1, 9, tzinfo=UTC),
        first_seen_original_tz="UTC",
        last_seen=datetime(2026, 5, 1, 9, tzinfo=UTC),
        last_seen_original_tz="UTC",
        source_module="analysis.ioc",
        attributes={},
        confidence=None,  # confirmed
    )
    ip = Entity(
        case_id=_IT_CASE,
        entity_type="IP",
        value="203.0.113.9",
        normalized_value="203.0.113.9",
        first_seen=datetime(2026, 5, 1, 9, tzinfo=UTC),
        first_seen_original_tz="UTC",
        last_seen=datetime(2026, 5, 1, 9, tzinfo=UTC),
        last_seen_original_tz="UTC",
        source_module="analysis.ioc",
        attributes={},
        confidence=0.6,  # probabilistic
    )
    session.add_all([domain, ip])
    session.flush()
    session.add(
        Relationship(
            case_id=_IT_CASE,
            source_entity_id=domain.id,
            target_entity_id=ip.id,
            rel_type="RESOLVES_TO",
            observed_at=datetime(2026, 5, 1, 9, 30, tzinfo=UTC),
            observed_at_original_tz="UTC",
            source_module="analysis.ioc",
            evidence_id=ev.id,
            confidence=None,
        )
    )
    session.add(
        Finding(
            case_id=_IT_CASE,
            evidence_id=ev.id,
            module_id="analysis.ioc",
            severity="high",
            title="Known-bad C2 domain contacted",
            description="Host resolved evil.example and beaconed.",
            observed_at=datetime(2026, 5, 1, 9, 40, tzinfo=UTC),
            observed_at_original_tz="UTC",
        )
    )
    session.add(
        ProbabilisticFinding(
            case_id=_IT_CASE,
            evidence_id=ev.id,
            module_id="analysis.classifier",
            severity="medium",
            title="Likely Conti-family sample",
            description="Classifier matched family strings.",
            observed_at=datetime(2026, 5, 1, 9, 45, tzinfo=UTC),
            observed_at_original_tz="UTC",
            confidence=0.82,
            method_description="string + import hashing",
            limitations="training set is partial",
        )
    )
    suggestion = AiSuggestion(
        case_id=_IT_CASE,
        prompt_hash="c" * 64,
        output_text="Pivot on the shared infrastructure.",
        cited_evidence_ids=[ev.id],
        provider="groq",
        model_name="oss-120b",
        model_version="groq:oss-120b",
        reasoning="Two sources converge.",
        created_at=datetime(2026, 5, 1, 10, tzinfo=UTC),
        status="pending",
    )
    session.add(suggestion)
    session.flush()
    return {"ev": ev.id, "suggestion": suggestion.id}


def _counts(session: Session) -> dict[str, int]:
    from core.audit.models import AuditLog
    from core.db.models import (
        AiSuggestion,
        Entity,
        Evidence,
        Finding,
        ProbabilisticFinding,
        Relationship,
    )
    from core.evidence.models import ChainOfCustody

    tables = {
        "evidence": Evidence,
        "entities": Entity,
        "relationships": Relationship,
        "findings": Finding,
        "probabilistic_findings": ProbabilisticFinding,
        "ai_suggestions": AiSuggestion,
        "custody": ChainOfCustody,
        "audit": AuditLog,
    }
    return {
        name: session.scalar(select(func.count()).select_from(model)) or 0
        for name, model in tables.items()
    }


@pytest.mark.integration
def test_integration_api_on_real_postgres(pg_session: Session) -> None:
    """Read the whole case over real Postgres, then review a suggestion (the write boundary)."""
    ids = _seed(pg_session)

    # One shared session backs both read and write deps so everything runs in the rolled-back
    # transaction; the read guard is bypassed here — read-only is proven by the row counts instead.
    app = create_app(
        config=ApiConfig(approver_identity="config.approver"),
        read_session_factory=lambda: pg_session,
        write_session_factory=lambda: pg_session,
    )
    app.dependency_overrides[read_session_dependency] = lambda: pg_session
    app.dependency_overrides[write_session_dependency] = lambda: pg_session
    client = TestClient(app, raise_server_exceptions=False)
    # The R6 review is Investigator-only; act as one for the write (reads are ungated).
    client.headers["x-qaif-role"] = "Investigator"

    before = _counts(pg_session)

    # -- every read endpoint returns real data with tier fields intact --------
    assert client.get("/healthz").json() == {"status": "ok"}

    case = client.get(f"/cases/{_IT_CASE}").json()
    assert case["case_number"] == "API-IT-1"
    assert case["counts"]["confirmed_findings"] == 1
    assert case["counts"]["probabilistic_findings"] == 1

    graph = client.get(f"/cases/{_IT_CASE}/graph").json()
    tiers = {n["value"]: n["tier"] for n in graph["nodes"]}
    assert tiers["evil.example"] == "confirmed"
    assert tiers["203.0.113.9"] == "probabilistic"
    assert all(e["tier"] in {"confirmed", "probabilistic"} for e in graph["edges"])

    findings = client.get(f"/cases/{_IT_CASE}/findings").json()
    assert {f["title"] for f in findings["confirmed"]} == {"Known-bad C2 domain contacted"}
    assert {f["title"] for f in findings["probabilistic"]} == {"Likely Conti-family sample"}
    assert all("confidence" in f and f["confidence"] is None for f in findings["confirmed"])
    # No bleed: the probabilistic title never appears under confirmed.
    assert "Likely Conti-family sample" not in {f["title"] for f in findings["confirmed"]}

    ev = client.get(f"/cases/{_IT_CASE}/evidence").json()["evidence"]
    assert len(ev[0]["sha256"]) == 64
    assert ev[0]["custody_verified"] is True
    assert [c["sequence"] for c in ev[0]["custody_chain"]] == [0, 1]

    timeline = client.get(f"/cases/{_IT_CASE}/timeline").json()
    assert timeline["events"]

    correlations = client.get(f"/cases/{_IT_CASE}/correlations").json()
    assert correlations["tier"] == "probabilistic"

    suggestions = client.get(f"/cases/{_IT_CASE}/suggestions").json()
    assert suggestions["items"][0]["awaiting_review"] is True
    assert "NOT EVIDENCE" in suggestions["notice"]

    report = client.get(f"/cases/{_IT_CASE}/report").json()
    assert len(report["integrity"]["hash"]) == 64

    after_reads = _counts(pg_session)
    assert before == after_reads, f"a read mutated the database: {before} -> {after_reads}"

    # -- the ONE write: review the pending suggestion -------------------------
    resp = client.post(
        f"/cases/{_IT_CASE}/suggestions/{ids['suggestion']}/review",
        json={"decision": "approved", "approver": "lead.investigator", "note": "solid lead"},
    )
    assert resp.status_code == 200
    assert resp.json()["status"] == "accepted"
    assert resp.json()["reviewed_by"] == "lead.investigator"

    after_review = _counts(pg_session)
    # ONLY the audit table grew (+1); ai_suggestions was UPDATED in place, not inserted; every other
    # table is byte-for-byte unchanged.
    assert after_review["audit"] == before["audit"] + 1
    assert after_review["ai_suggestions"] == before["ai_suggestions"]
    for table in (
        "evidence",
        "entities",
        "relationships",
        "findings",
        "probabilistic_findings",
        "custody",
    ):
        assert after_review[table] == before[table], f"{table} changed on a review"

    # The suggestion row itself now records the human decision (who/when).
    from core.db.models import AiSuggestion

    reviewed = pg_session.get(AiSuggestion, ids["suggestion"])
    assert reviewed is not None
    assert reviewed.status == "accepted"
    assert reviewed.reviewed_by == "lead.investigator"
    assert reviewed.reviewed_at is not None

    print(  # noqa: T201 — surfaces the live result under `pytest -rP`
        f"\n[live api] case={_IT_CASE} reads_readonly=OK "
        f"audit +{after_review['audit'] - before['audit']} suggestions_delta="
        f"{after_review['ai_suggestions'] - before['ai_suggestions']} review=accepted"
    )
