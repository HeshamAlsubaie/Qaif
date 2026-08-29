"""Real-Postgres tests for POST /cases/{case_id}/evidence — the FOURTH audited write (add-to-case).

Add-to-case is DB-bound: the flush-assigned ids, the get-or-create by natural key, and the custody
append (hash-linked, with a ``pg_advisory_xact_lock``) all require a real Postgres. So the sealing
behaviour (ONE intel-snapshot evidence + ONE ACQUIRED custody event per add, probabilistic
entity/finding, a valid chain, granularity, idempotency, and the R10 audit) is proven here; the
write-route invariant (exactly four audited writes) is a unit test in ``test_inventory.py``, and the
role/actor/404/validation guards are DB-free in ``test_add_to_case.py``. Skips (never fails) when
Postgres is unavailable. All data is seeded in a rolled-back transaction.
"""

from __future__ import annotations

import os
from collections.abc import Iterator
from pathlib import Path

import pytest
from sqlalchemy import func, select
from sqlalchemy.orm import Session, sessionmaker
from starlette.testclient import TestClient

from core.db.session import engine_from_url
from modules.api import create_app
from modules.api.config import ApiConfig
from modules.api.db import open_write_session, read_session_dependency, write_session_dependency

_REPO_ROOT = Path(__file__).resolve().parents[3]
_ACTOR = "analyst.hesham"
_INDICATOR = "add-demo.example"
_PERFORMED_AT = "2026-08-29T09:15:00+00:00"


def _result(source: str = "VirusTotal", status: str = "ok") -> dict[str, object]:
    return {
        "source": source,
        "family": "reputation",
        "queried_value": _INDICATOR,
        "status": status,
        "timestamp": _PERFORMED_AT,
        "tier": "external-source-claim",
        "confirmed": False,
        "payload": {"malicious": 3, "harmless": 60} if status == "ok" else None,
    }


def _add_body(
    result: dict[str, object] | None = None, *, actor: str | None = _ACTOR
) -> dict[str, object]:
    body: dict[str, object] = {
        "indicator": _INDICATOR,
        "detected_type": "domain",
        "lookup_result": result if result is not None else _result(),
        "lookup_performed_at": _PERFORMED_AT,
    }
    if actor is not None:
        body["actor"] = actor
    return body


def _db_url() -> str | None:
    return os.environ.get("QAIF_TEST_DATABASE_URL") or os.environ.get("DATABASE_URL")


@pytest.fixture
def pg_session() -> Iterator[Session]:
    url = _db_url()
    if not url:
        pytest.skip("set QAIF_TEST_DATABASE_URL/DATABASE_URL to run the live add-to-case test")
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


def _client(pg_session: Session, *, role: str | None = "Investigator") -> TestClient:
    app = create_app(
        config=ApiConfig(),
        read_session_factory=lambda: pg_session,
        write_session_factory=lambda: pg_session,
    )

    def _write_dep() -> Iterator[Session]:
        yield from open_write_session(lambda: pg_session)  # type: ignore[arg-type]

    app.dependency_overrides[read_session_dependency] = lambda: pg_session
    app.dependency_overrides[write_session_dependency] = _write_dep
    client = TestClient(app, raise_server_exceptions=False)
    if role is not None:
        client.headers["x-qaif-role"] = role
    return client


def _open_case(client: TestClient, title: str = "add-to-case host") -> int:
    """Open a real case via POST /cases so add-to-case collects into a genuinely opened case."""
    resp = client.post("/cases", json={"title": title, "reason": "collect leads", "opener": _ACTOR})
    assert resp.status_code == 200, resp.text
    case_id: int = resp.json()["case_id"]
    return case_id


@pytest.mark.integration
def test_add_one_finding_seals_it_as_one_acquired_custody_event(pg_session: Session) -> None:
    """Adding ONE finding to an opened case seals ONE intel-snapshot Evidence (probabilistic, a
    claim record — NOT confirmed) with ONE ACQUIRED custody entry whose chain verifies, plus a
    probabilistic Entity + Finding, an R10 audit attributed to ``actor (role)``. Genesis intact."""
    from core.audit.models import AuditLog
    from core.db.models import Entity, Evidence, ProbabilisticFinding
    from core.evidence.custody import verify_case_chain, verify_chain
    from core.evidence.models import ChainOfCustody

    client = _client(pg_session)
    case_id = _open_case(client)

    resp = client.post(f"/cases/{case_id}/evidence", json=_add_body())
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["case_id"] == case_id
    evidence_id = body["evidence_id"]

    # Intel-snapshot evidence — a claim record (honest typing); source_description names the claim.
    evidence = pg_session.get(Evidence, evidence_id)
    assert evidence is not None
    assert evidence.evidence_type == "intel-snapshot"
    assert evidence.sha256 == body["sha256"]
    assert _INDICATOR in evidence.source_description
    assert "external source claims" in evidence.source_description
    assert "VirusTotal" in evidence.source_description

    # The indicator entity is PROBABILISTIC (a lead, R4) — non-null confidence.
    entity = pg_session.get(Entity, body["entity_id"])
    assert entity is not None
    assert entity.entity_type == "Domain"
    assert entity.confidence is not None

    # The finding is PROBABILISTIC (separate table), citing the snapshot (R4).
    assert len(body["finding_ids"]) == 1
    finding = pg_session.get(ProbabilisticFinding, body["finding_ids"][0])
    assert finding is not None
    assert finding.evidence_id == evidence_id
    assert finding.confidence is not None

    # ONE ACQUIRED custody event for this evidence, and its chain verifies (R3).
    origin = body["custody_entry"]
    assert origin["action"] == "ACQUIRED"
    assert origin["actor"] == _ACTOR  # the pure identity (a person), not the role
    entries = list(
        pg_session.scalars(
            select(ChainOfCustody).where(ChainOfCustody.evidence_id == evidence_id)
        ).all()
    )
    assert len(entries) == 1
    assert entries[0].id == origin["custody_entry_id"]
    assert entries[0].entry_hash == origin["entry_hash"]
    assert verify_chain(pg_session, evidence_id).valid is True
    # The case's own genesis chain (from open-case) is untouched and still valid.
    assert verify_case_chain(pg_session, case_id).valid is True

    # R10 audit: a DISTINCT act from promote — case.add_evidence, attributed to actor + role.
    audits = list(
        pg_session.scalars(
            select(AuditLog).where(
                AuditLog.case_id == case_id, AuditLog.action == "case.add_evidence"
            )
        ).all()
    )
    assert len(audits) == 1
    assert audits[0].actor == f"{_ACTOR} (Investigator)"
    assert _INDICATOR in (audits[0].details or "")


@pytest.mark.integration
def test_two_adds_are_two_distinct_acquired_custody_events(pg_session: Session) -> None:
    """Granularity: two separate adds (two different source results) → two distinct intel-snapshots,
    each with its OWN ACQUIRED custody event — never merged into one."""
    from core.db.models import Evidence
    from core.evidence.models import ChainOfCustody

    client = _client(pg_session)
    case_id = _open_case(client)

    first = client.post(f"/cases/{case_id}/evidence", json=_add_body(_result("VirusTotal"))).json()
    second = client.post(f"/cases/{case_id}/evidence", json=_add_body(_result("OTX"))).json()

    assert first["evidence_id"] != second["evidence_id"]
    assert first["sha256"] != second["sha256"]

    # Two intel-snapshot evidences for the case, and two ACQUIRED custody events (one per add).
    ev_count = pg_session.scalar(
        select(func.count())
        .select_from(Evidence)
        .where(Evidence.case_id == case_id, Evidence.evidence_type == "intel-snapshot")
    )
    assert ev_count == 2
    acquired = pg_session.scalar(
        select(func.count())
        .select_from(ChainOfCustody)
        .where(
            ChainOfCustody.case_id == case_id,
            ChainOfCustody.evidence_id.is_not(None),
            ChainOfCustody.action == "ACQUIRED",
        )
    )
    assert acquired == 2


@pytest.mark.integration
def test_adding_the_identical_finding_twice_is_idempotent(pg_session: Session) -> None:
    """Idempotent by (case, sha256): re-adding the IDENTICAL finding reuses the snapshot — no
    duplicate evidence and no second custody event for the same sealed bytes."""
    from core.db.models import Evidence
    from core.evidence.models import ChainOfCustody

    client = _client(pg_session)
    case_id = _open_case(client)

    first = client.post(f"/cases/{case_id}/evidence", json=_add_body()).json()
    second = client.post(f"/cases/{case_id}/evidence", json=_add_body()).json()

    assert second["evidence_id"] == first["evidence_id"]
    assert second["sha256"] == first["sha256"]
    ev_count = pg_session.scalar(
        select(func.count()).select_from(Evidence).where(Evidence.case_id == case_id)
    )
    assert ev_count == 1
    custody_count = pg_session.scalar(
        select(func.count())
        .select_from(ChainOfCustody)
        .where(ChainOfCustody.evidence_id == first["evidence_id"])
    )
    assert custody_count == 1


@pytest.mark.integration
def test_add_to_nonexistent_case_is_404_and_writes_nothing(pg_session: Session) -> None:
    """Adding to a nonexistent case is a clean 404 against a REAL database; nothing sealed."""
    from core.db.models import Evidence
    from core.evidence.models import ChainOfCustody

    before = {
        "evidence": pg_session.scalar(select(func.count()).select_from(Evidence)),
        "custody": pg_session.scalar(select(func.count()).select_from(ChainOfCustody)),
    }
    resp = _client(pg_session).post("/cases/42424242/evidence", json=_add_body())
    assert resp.status_code == 404
    assert pg_session.scalar(select(func.count()).select_from(Evidence)) == before["evidence"]
    assert pg_session.scalar(select(func.count()).select_from(ChainOfCustody)) == before["custody"]


@pytest.mark.integration
def test_add_as_viewer_is_403_and_writes_nothing(pg_session: Session) -> None:
    """A Viewer adding to a case is refused with a 403 against a REAL database — the gate fires
    before any write, so evidence and custody counts are unchanged."""
    from core.db.models import Evidence
    from core.evidence.models import ChainOfCustody

    client = _client(pg_session)  # Investigator, to open the case
    case_id = _open_case(client)

    before = {
        "evidence": pg_session.scalar(select(func.count()).select_from(Evidence)),
        "custody": pg_session.scalar(select(func.count()).select_from(ChainOfCustody)),
    }
    viewer = _client(pg_session, role="Viewer")
    resp = viewer.post(f"/cases/{case_id}/evidence", json=_add_body())
    assert resp.status_code == 403
    assert "Investigator role" in resp.json()["detail"]
    assert pg_session.scalar(select(func.count()).select_from(Evidence)) == before["evidence"]
    assert pg_session.scalar(select(func.count()).select_from(ChainOfCustody)) == before["custody"]


@pytest.mark.integration
def test_get_evidence_manifest_lists_the_added_finding(pg_session: Session) -> None:
    """The existing GET /cases/{id}/evidence still works and now lists the added intel-snapshot with
    its verified custody chain — GET lists, POST adds, same path."""
    client = _client(pg_session)
    case_id = _open_case(client)
    added = client.post(f"/cases/{case_id}/evidence", json=_add_body()).json()

    manifest = client.get(f"/cases/{case_id}/evidence")
    assert manifest.status_code == 200
    items = manifest.json()["evidence"]
    ids = {e["evidence_id"] for e in items}
    assert added["evidence_id"] in ids
    snapshot = next(e for e in items if e["evidence_id"] == added["evidence_id"])
    assert snapshot["evidence_type"] == "intel-snapshot"
    assert snapshot["custody_verified"] is True
