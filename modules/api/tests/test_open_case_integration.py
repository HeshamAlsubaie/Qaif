"""Real-Postgres tests for POST /cases — the THIRD audited write (open an empty case container).

Open-case is DB-bound: the flush-assigned case id, the case-genesis custody append (hash-linked,
with a ``pg_advisory_xact_lock``), and verifying the genesis chain all require a real Postgres — a
fake session cannot stand in. So the genesis behaviour (empty attributed case, ONE case-scoped
custody origin recording who/when/why, a valid chain, no entities/evidence, atomic rollback, R10
audit) is proven here; the write-route invariant (exactly three audited writes) is a unit test in
``test_inventory.py``, and the validation/role/opener guards are DB-free in ``test_open_case.py``.
Skips (never fails) when Postgres is unavailable. All data is seeded in a rolled-back transaction.
"""

from __future__ import annotations

import os
from collections.abc import Iterator
from datetime import UTC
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
_OPENER = "analyst.hesham"
_TITLE = "Suspicious beaconing on host-42"
_REASON = "triage a SOC alert about repeated outbound C2-like beacons"


def _body(**overrides: object) -> dict[str, object]:
    body: dict[str, object] = {"title": _TITLE, "reason": _REASON, "opener": _OPENER}
    body.update(overrides)
    return body


def _db_url() -> str | None:
    return os.environ.get("QAIF_TEST_DATABASE_URL") or os.environ.get("DATABASE_URL")


@pytest.fixture
def pg_session() -> Iterator[Session]:
    url = _db_url()
    if not url:
        pytest.skip("set QAIF_TEST_DATABASE_URL/DATABASE_URL to run the live open-case test")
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

    # Route writes through the REAL open_write_session so the production rollback-on-error path is
    # exercised (a bare ``lambda: pg_session`` would bypass it and never roll back).
    def _write_dep() -> Iterator[Session]:
        yield from open_write_session(lambda: pg_session)  # type: ignore[arg-type]

    app.dependency_overrides[read_session_dependency] = lambda: pg_session
    app.dependency_overrides[write_session_dependency] = _write_dep
    client = TestClient(app, raise_server_exceptions=False)
    # Open-case is Investigator-only; act as one by default. role=None/"Viewer" hits the 403 gate.
    if role is not None:
        client.headers["x-qaif-role"] = role
    return client


@pytest.mark.integration
def test_open_case_creates_empty_attributed_case_with_genesis_custody(pg_session: Session) -> None:
    """A NEW case is an EMPTY, attributed container: a Case row (title, opened_by, opened_at UTC) +
    ONE case-genesis custody entry (evidence_id NULL, action ACQUIRED, actor=opener, the reason in
    details) whose chain verifies with entries_checked=1 — and NO entities, evidence, findings."""
    from core.audit.models import AuditLog
    from core.cases.models import Case
    from core.db.models import Entity, Evidence, ProbabilisticFinding
    from core.evidence.custody import verify_case_chain
    from core.evidence.models import ChainOfCustody

    resp = _client(pg_session).post("/cases", json=_body())
    assert resp.status_code == 200, resp.text
    body = resp.json()

    case_id = body["case_id"]
    assert body["title"] == _TITLE
    assert body["opened_by"] == _OPENER
    assert body["reason"] == _REASON

    # Case row — attributed to the opener (the person), opened_at is UTC (R8).
    case = pg_session.get(Case, case_id)
    assert case is not None
    assert case.title == _TITLE
    assert case.opened_by == _OPENER
    assert case.opened_at.tzinfo is not None
    assert case.opened_at.utcoffset() == UTC.utcoffset(None)

    # EMPTY container: no entities, no evidence, no probabilistic findings for this case.
    assert (
        pg_session.scalar(select(func.count()).select_from(Entity).where(Entity.case_id == case_id))
        == 0
    )
    assert (
        pg_session.scalar(
            select(func.count()).select_from(Evidence).where(Evidence.case_id == case_id)
        )
        == 0
    )
    assert (
        pg_session.scalar(
            select(func.count())
            .select_from(ProbabilisticFinding)
            .where(ProbabilisticFinding.case_id == case_id)
        )
        == 0
    )

    # ONE genesis custody entry — case-scoped (evidence_id NULL), who/when/why, and it verifies.
    entries = list(
        pg_session.scalars(select(ChainOfCustody).where(ChainOfCustody.case_id == case_id)).all()
    )
    assert len(entries) == 1
    genesis = entries[0]
    assert genesis.evidence_id is None  # case-genesis, precedes any evidence
    assert genesis.action == "ACQUIRED"
    assert genesis.actor == _OPENER  # the pure identity (a person), not the role
    assert genesis.recorded_at.tzinfo is not None
    assert _REASON in (genesis.details or "")  # WHY the case was opened (R10)

    # The response's custody_origin echoes the stored genesis entry so the caller can confirm it.
    origin = body["custody_origin"]
    assert origin["custody_entry_id"] == genesis.id
    assert origin["actor"] == _OPENER
    assert origin["entry_hash"] == genesis.entry_hash
    assert origin["prev_hash"] == genesis.prev_hash

    # The case-genesis chain verifies: exactly one entry checked, valid.
    report = verify_case_chain(pg_session, case_id)
    assert report.valid is True
    assert report.entries_checked == 1

    # R10 audit: opener + authorizing role + reason.
    audits = list(
        pg_session.scalars(
            select(AuditLog).where(AuditLog.case_id == case_id, AuditLog.action == "case.open")
        ).all()
    )
    assert len(audits) == 1
    assert audits[0].actor == f"{_OPENER} (Investigator)"  # identity + role in the audit
    assert _REASON in (audits[0].details or "")
    assert _OPENER in (audits[0].details or "")


@pytest.mark.integration
def test_open_case_as_viewer_is_403_and_writes_nothing_to_the_database(pg_session: Session) -> None:
    """A Viewer opening a case is refused with a 403 against a REAL database — the gate fires before
    any write: case and custody row counts are unchanged (nothing was ever written)."""
    from core.cases.models import Case
    from core.evidence.models import ChainOfCustody

    before = {
        "cases": pg_session.scalar(select(func.count()).select_from(Case)),
        "custody": pg_session.scalar(select(func.count()).select_from(ChainOfCustody)),
    }

    resp = _client(pg_session, role="Viewer").post("/cases", json=_body())
    assert resp.status_code == 403
    assert "Investigator role" in resp.json()["detail"]

    assert pg_session.scalar(select(func.count()).select_from(Case)) == before["cases"]
    assert pg_session.scalar(select(func.count()).select_from(ChainOfCustody)) == before["custody"]


@pytest.mark.integration
def test_open_case_is_atomic_a_failing_audit_rolls_everything_back(
    pg_session: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Force the LAST step (the audit write) to fail → the WHOLE open rolls back: no case row and no
    orphan genesis custody entry. All-or-nothing (a genesis with no case, or a case with no genesis,
    would both be forensic defects)."""
    from core.cases.models import Case
    from core.evidence.models import ChainOfCustody
    from modules.api import service

    def _boom(*_args: object, **_kwargs: object) -> None:
        raise RuntimeError("audit write failed mid-open")

    monkeypatch.setattr(service, "record_audit", _boom)

    before = {
        "cases": pg_session.scalar(select(func.count()).select_from(Case)),
        "custody": pg_session.scalar(select(func.count()).select_from(ChainOfCustody)),
    }

    resp = _client(pg_session).post("/cases", json=_body(title="should roll back"))
    assert resp.status_code == 500  # the failure surfaced, not a silent partial write

    assert pg_session.scalar(select(func.count()).select_from(Case)) == before["cases"]
    assert pg_session.scalar(select(func.count()).select_from(ChainOfCustody)) == before["custody"]
    assert (
        pg_session.scalar(
            select(func.count()).select_from(Case).where(Case.title == "should roll back")
        )
        == 0
    )
