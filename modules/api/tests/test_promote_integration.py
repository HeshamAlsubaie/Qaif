"""Real-Postgres tests for POST /cases/promote — the SECOND audited write.

Promotion is inherently DB-bound: flush-assigned ids, get-or-create by natural key, and the custody
advisory lock (``pg_advisory_xact_lock``) all require a real Postgres — a fake session cannot stand
in. So the behaviour (new/existing case, atomic rollback, idempotency, a valid ACQUIRED custody
chain, probabilistic findings) is proven here; the write-route invariant (exactly two audited
writes) is a unit test in ``test_inventory.py``. Skips (never fails) when Postgres is unavailable.
All data is seeded in a rolled-back transaction, so committed data is untouched.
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
from modules.api.db import open_write_session, read_session_dependency, write_session_dependency

_REPO_ROOT = Path(__file__).resolve().parents[3]
_PROMOTER = "operator.one"
_LOOKED_UP_AT = "2026-08-29T09:15:00+00:00"

# A domain indicator + two source results (one "ok" hit → one lead finding; one "not_found" → none).
_INDICATOR = "promote-demo.example"
_LOOKUP_RESULTS = [
    {
        "source": "VirusTotal",
        "family": "reputation",
        "queried_value": _INDICATOR,
        "status": "ok",
        "timestamp": "2026-08-29T09:15:00+00:00",
        "tier": "external-source-claim",
        "confirmed": False,
        "resolved_from": None,
        "elapsed_ms": 12.0,
        "payload": {"malicious": 3, "harmless": 60},
        "error": None,
    },
    {
        "source": "OTX",
        "family": "osint",
        "queried_value": _INDICATOR,
        "status": "not_found",
        "timestamp": "2026-08-29T09:15:00+00:00",
        "tier": "external-source-claim",
        "confirmed": False,
        "resolved_from": None,
        "elapsed_ms": 8.0,
        "payload": None,
        "error": None,
    },
]


def _body(target: dict[str, object], *, promoter: str | None = _PROMOTER) -> dict[str, object]:
    body: dict[str, object] = {
        "indicator": _INDICATOR,
        "detected_type": "domain",
        "lookup_results": _LOOKUP_RESULTS,
        "lookup_performed_at": _LOOKED_UP_AT,
        "target": target,
    }
    # The promoter is the investigator opening the case (R10) — supplied explicitly on the request,
    # NOT drawn from the AI-review approver knob (which these tests deliberately leave unset).
    if promoter is not None:
        body["promoter"] = promoter
    return body


def _db_url() -> str | None:
    return os.environ.get("QAIF_TEST_DATABASE_URL") or os.environ.get("DATABASE_URL")


@pytest.fixture
def pg_session() -> Iterator[Session]:
    url = _db_url()
    if not url:
        pytest.skip("set QAIF_TEST_DATABASE_URL/DATABASE_URL to run the live promote test")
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


def _client(
    pg_session: Session, *, config: ApiConfig | None = None, role: str | None = "Investigator"
) -> TestClient:
    # No approver_identity configured: promotion must resolve its promoter from the request (field/
    # header) or its own API_PROMOTER_IDENTITY knob — never the R6 AI-review approver.
    app = create_app(
        config=config or ApiConfig(),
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
    # Promotion is Investigator-only; the write tests act as one by default (a Viewer 403s before
    # any write). ``role=None``/``"Viewer"`` exercises the fail-closed gate.
    if role is not None:
        client.headers["x-qaif-role"] = role
    return client


@pytest.mark.integration
def test_promote_new_case_creates_the_full_custody_sealed_case(pg_session: Session) -> None:
    """A NEW-case promotion creates Case + probabilistic indicator Entity + intel-snapshot Evidence
    (sha256 of canonical results) + ACQUIRED custody (verify_chain passes) + probabilistic
    Findings + audit — all in one transaction. Custody BEGINS here."""
    import hashlib
    import json

    from core.audit.models import AuditLog
    from core.cases.models import Case
    from core.db.models import Entity, Evidence, ProbabilisticFinding
    from core.evidence.custody import verify_chain
    from core.evidence.models import ChainOfCustody

    resp = _client(pg_session).post(
        "/cases/promote", json=_body({"mode": "new", "title": "Promoted: demo domain"})
    )
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["created"] is True
    assert body["custody_started"] is True
    assert body["finding_count"] == 1  # only the one "ok" source became a lead finding

    case_id = body["case_id"]
    case = pg_session.get(Case, case_id)
    assert case is not None and case.title == "Promoted: demo domain"
    assert case.opened_by == _PROMOTER

    # Indicator entity — PROBABILISTIC (a lead, not confirmed): confidence is non-null (R4).
    entity = pg_session.get(Entity, body["entity_id"])
    assert entity is not None
    assert entity.entity_type == "Domain"
    assert entity.normalized_value == _INDICATOR
    assert entity.confidence is not None  # ⇒ probabilistic

    # Intel-snapshot evidence — honest typing + SHA-256 seals the canonical source snapshot (R2).
    evidence = pg_session.get(Evidence, body["evidence_id"])
    assert evidence is not None
    assert evidence.evidence_type == "intel-snapshot"
    expected = hashlib.sha256(
        json.dumps(
            _LOOKUP_RESULTS, sort_keys=True, separators=(",", ":"), ensure_ascii=False
        ).encode("utf-8")
    ).hexdigest()
    assert evidence.sha256 == body["sha256"] == expected
    assert _INDICATOR in evidence.source_description
    assert "external source claims" in evidence.source_description

    # Custody: ONE ACQUIRED origin, and the hash chain verifies (R3).
    entries = list(
        pg_session.scalars(
            select(ChainOfCustody).where(ChainOfCustody.evidence_id == evidence.id)
        ).all()
    )
    assert len(entries) == 1
    assert entries[0].action == "ACQUIRED"
    assert entries[0].actor == _PROMOTER
    assert verify_chain(pg_session, evidence.id).valid is True

    # Findings — probabilistic (separate table), citing the snapshot (R4).
    findings = list(
        pg_session.scalars(
            select(ProbabilisticFinding).where(ProbabilisticFinding.case_id == case_id)
        ).all()
    )
    assert len(findings) == 1
    assert findings[0].evidence_id == evidence.id
    assert findings[0].confidence is not None  # ⇒ probabilistic

    # R10 audit row with the promotion provenance.
    audits = list(
        pg_session.scalars(
            select(AuditLog).where(
                AuditLog.case_id == case_id, AuditLog.action == "case.promote_ioc"
            )
        ).all()
    )
    assert len(audits) == 1
    # R10 attribution carries the identity AND the access role that authorized the write; the case's
    # opened_by and the custody actor stay the pure identity (a person, not a role).
    assert audits[0].actor == f"{_PROMOTER} (Investigator)"
    assert _INDICATOR in (audits[0].details or "")


@pytest.mark.integration
def test_promote_existing_case_augments_without_creating(pg_session: Session) -> None:
    """An EXISTING-case promotion augments it — no new case; created is False."""
    from core.cases.models import Case

    seed = Case(
        case_number="PROMO-EXIST-1",
        title="pre-existing case",
        classification="restricted",
        opened_at=datetime(2026, 5, 1, tzinfo=UTC),
        opened_by="analyst.zero",
    )
    pg_session.add(seed)
    pg_session.flush()
    seed_id = seed.id  # capture before the request commits + closes the session (expires the row)
    before_cases = pg_session.scalar(select(func.count()).select_from(Case))

    resp = _client(pg_session).post(
        "/cases/promote", json=_body({"mode": "existing", "case_id": seed_id})
    )
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["created"] is False
    assert body["case_id"] == seed_id
    # No new case row was created.
    assert pg_session.scalar(select(func.count()).select_from(Case)) == before_cases


@pytest.mark.integration
def test_promote_existing_missing_case_is_404(pg_session: Session) -> None:
    """Promoting into an unknown case is a clean 404 — nothing created."""
    resp = _client(pg_session).post(
        "/cases/promote", json=_body({"mode": "existing", "case_id": 42424242})
    )
    assert resp.status_code == 404


@pytest.mark.integration
def test_promote_is_atomic_a_midway_failure_rolls_everything_back(
    pg_session: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Force the LAST step (the audit write) to fail → the WHOLE promotion rolls back: no case, no
    evidence, no custody. This is what makes auto-flow safe: all-or-nothing."""
    from core.cases.models import Case
    from core.db.models import Evidence
    from core.evidence.models import ChainOfCustody
    from modules.api import service

    def _boom(*_args: object, **_kwargs: object) -> None:
        raise RuntimeError("audit write failed mid-promotion")

    monkeypatch.setattr(service, "record_audit", _boom)

    before = {
        "cases": pg_session.scalar(select(func.count()).select_from(Case)),
        "evidence": pg_session.scalar(select(func.count()).select_from(Evidence)),
        "custody": pg_session.scalar(select(func.count()).select_from(ChainOfCustody)),
    }

    resp = _client(pg_session).post(
        "/cases/promote", json=_body({"mode": "new", "title": "should roll back"})
    )
    assert resp.status_code == 500  # the failure surfaced, not a silent partial write

    # NOTHING persisted — the case, its evidence, and its custody all rolled back together.
    assert pg_session.scalar(select(func.count()).select_from(Case)) == before["cases"]
    assert pg_session.scalar(select(func.count()).select_from(Evidence)) == before["evidence"]
    assert pg_session.scalar(select(func.count()).select_from(ChainOfCustody)) == before["custody"]
    assert (
        pg_session.scalar(
            select(func.count()).select_from(Case).where(Case.title == "should roll back")
        )
        == 0
    )


@pytest.mark.integration
def test_promote_is_idempotent_no_duplicate_snapshot(pg_session: Session) -> None:
    """Re-promoting the same indicator + results into the same case reuses the snapshot (same
    sha256) and never double-seals custody — the get-or-create natural keys hold."""
    from core.db.models import Evidence
    from core.evidence.models import ChainOfCustody

    client = _client(pg_session)
    first = client.post(
        "/cases/promote", json=_body({"mode": "new", "title": "idempotent case"})
    ).json()
    case_id = first["case_id"]

    second = client.post(
        "/cases/promote", json=_body({"mode": "existing", "case_id": case_id})
    ).json()

    assert second["sha256"] == first["sha256"]
    assert second["evidence_id"] == first["evidence_id"]  # same snapshot, not a new one
    # Exactly one evidence row and one custody entry for this case's snapshot.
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
def test_promote_unsupported_indicator_type_is_400(pg_session: Session) -> None:
    """An indicator with no canonical entity type (a CVE) is a clean 400, not an invented type."""
    body = _body({"mode": "new", "title": "cve promote"})
    body["indicator"] = "CVE-2021-44228"
    body["detected_type"] = "cve"
    resp = _client(pg_session).post("/cases/promote", json=body)
    assert resp.status_code == 400


@pytest.mark.integration
def test_promote_attributes_to_the_x_qaif_actor_header(pg_session: Session) -> None:
    """The promoter can be supplied via the ``x-qaif-actor`` header (the auth stand-in) — it becomes
    the case opener + custody actor + audit actor, with NO approver config anywhere."""
    from core.audit.models import AuditLog
    from core.cases.models import Case
    from core.db.models import Evidence
    from core.evidence.models import ChainOfCustody

    header_actor = "investigator.from.header"
    resp = _client(pg_session).post(
        "/cases/promote",
        json=_body({"mode": "new", "title": "header-attributed case"}, promoter=None),
        headers={"x-qaif-actor": header_actor},
    )
    assert resp.status_code == 200, resp.text
    body = resp.json()
    case_id = body["case_id"]

    case = pg_session.get(Case, case_id)
    assert case is not None and case.opened_by == header_actor

    evidence = pg_session.get(Evidence, body["evidence_id"])
    assert evidence is not None
    custody = list(
        pg_session.scalars(
            select(ChainOfCustody).where(ChainOfCustody.evidence_id == evidence.id)
        ).all()
    )
    assert custody and custody[0].actor == header_actor

    audits = list(
        pg_session.scalars(
            select(AuditLog).where(
                AuditLog.case_id == case_id, AuditLog.action == "case.promote_ioc"
            )
        ).all()
    )
    assert audits and audits[0].actor == f"{header_actor} (Investigator)"


@pytest.mark.integration
def test_promote_falls_back_to_configured_promoter_identity(pg_session: Session) -> None:
    """With no request-supplied promoter, promotion falls back to API_PROMOTER_IDENTITY — a
    SEPARATE knob from the AI-review approver, which stays unset."""
    from core.cases.models import Case

    configured = "configured.promoter"
    client = _client(pg_session, config=ApiConfig(promoter_identity=configured))
    resp = client.post(
        "/cases/promote",
        json=_body({"mode": "new", "title": "config-default case"}, promoter=None),
    )
    assert resp.status_code == 200, resp.text
    case = pg_session.get(Case, resp.json()["case_id"])
    assert case is not None and case.opened_by == configured


@pytest.mark.integration
def test_promote_without_any_promoter_is_422_not_the_approver_error(pg_session: Session) -> None:
    """No promoter anywhere (no field, no header, no API_PROMOTER_IDENTITY) → a clean, promote-
    SPECIFIC 422 (R10) — NOT the AI-review approver message, independent of the approver knob."""
    resp = _client(pg_session).post(
        "/cases/promote",
        json=_body({"mode": "new", "title": "unattributable case"}, promoter=None),
    )
    assert resp.status_code == 422
    detail = resp.json()["detail"]
    assert "attributable to an investigator" in detail
    assert "promoter" in detail
    assert "approver" not in detail.lower()  # never the R6 approver error


@pytest.mark.integration
def test_promote_as_viewer_is_403_and_writes_nothing_to_the_database(pg_session: Session) -> None:
    """A Viewer promoting is refused with a 403 against a REAL database — proving the gate fires
    before any write: case, evidence, and custody row counts are unchanged (nothing rolled back
    because nothing was ever written)."""
    from core.cases.models import Case
    from core.db.models import Evidence
    from core.evidence.models import ChainOfCustody

    before = {
        "cases": pg_session.scalar(select(func.count()).select_from(Case)),
        "evidence": pg_session.scalar(select(func.count()).select_from(Evidence)),
        "custody": pg_session.scalar(select(func.count()).select_from(ChainOfCustody)),
    }

    resp = _client(pg_session, role="Viewer").post(
        "/cases/promote", json=_body({"mode": "new", "title": "viewer must not write"})
    )
    assert resp.status_code == 403
    assert "Investigator role" in resp.json()["detail"]

    assert pg_session.scalar(select(func.count()).select_from(Case)) == before["cases"]
    assert pg_session.scalar(select(func.count()).select_from(Evidence)) == before["evidence"]
    assert pg_session.scalar(select(func.count()).select_from(ChainOfCustody)) == before["custody"]
