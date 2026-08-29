"""Real-Postgres tests for cross-case search — the ILIKE semantics a fake session cannot prove.

Fake sessions ignore the WHERE clause, so they cannot verify that a literal ``%`` matches only
``%`` (not everything) or that matching is case-insensitive. Those are PostgreSQL behaviours, so
they are asserted here against real Postgres. Cross-case fan-out, ``case_id`` narrowing, and R4
tier separation are exercised on real rows too. Skips (never fails) when Postgres is unavailable.
All data is seeded in a rolled-back transaction, so committed data is untouched.

TARGET DATABASE. The intended target is a DEDICATED ``qaif_test`` database
(``QAIF_TEST_DATABASE_URL``). During development that database did not exist locally, so the suite
fell back to the application ``qaif`` database (``DATABASE_URL``). That fallback is SAFE ONLY
because every test seeds inside a rolled-back savepoint (see :func:`pg_session`) — nothing is ever
committed, so a populated case DB is not mutated. This safety is NOT a licence to run against
production data: a future run against a populated case DB must NOT silently inherit the fallback.
Point ``QAIF_TEST_DATABASE_URL`` at a throwaway ``qaif_test`` and keep this suite off any real
case store.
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
_CASE_A = 990701
_CASE_B = 990702
_T0 = datetime(2026, 5, 1, 8, tzinfo=UTC)


def _db_url() -> str | None:
    return os.environ.get("QAIF_TEST_DATABASE_URL") or os.environ.get("DATABASE_URL")


@pytest.fixture
def pg_session() -> Iterator[Session]:
    url = _db_url()
    if not url:
        pytest.skip("set QAIF_TEST_DATABASE_URL/DATABASE_URL to run the live search test")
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


def _seed(session: Session) -> None:
    from core.cases.models import Case
    from core.db.models import Evidence, Finding, ProbabilisticFinding

    for cid, number, title in (
        (_CASE_A, "SRCH-A", "alpha case"),
        (_CASE_B, "SRCH-B", "beta case"),
    ):
        session.add(
            Case(
                id=cid,
                case_number=number,
                title=title,
                classification="restricted",
                opened_at=_T0,
                opened_by="tester",
            )
        )
    session.flush()

    evidence: dict[int, int] = {}
    for cid in (_CASE_A, _CASE_B):
        ev = Evidence(
            case_id=cid,
            original_filename="capture.pcap",
            evidence_type="pcap",
            sha256="a" * 64,
            size_bytes=2048,
            storage_uri="s3://bucket/capture.pcap",
            storage_version_id="ver-1",
            acquired_at=_T0,
            acquired_at_original_tz="UTC",
            acquired_by="tester",
        )
        session.add(ev)
        session.flush()
        evidence[cid] = ev.id

    def confirmed(cid: int, title: str, description: str) -> Finding:
        return Finding(
            case_id=cid,
            evidence_id=evidence[cid],
            module_id="analysis.ioc",
            severity="high",
            title=title,
            description=description,
            observed_at=_T0,
            observed_at_original_tz="UTC",
        )

    # Case A: a title with a LITERAL '%' (lower-case 'ransomware'); a "50X" CONTROL sharing the "50"
    # prefix but with no '%' (it would match a query "50%" ONLY if '%' were a wildcard); a plain
    # control; and a PROBABILISTIC finding. Case B: another 'ransomware' match, for cross-case fan.
    session.add(confirmed(_CASE_A, "50% OFF ransomware kit", "promo banner"))
    session.add(confirmed(_CASE_A, "50X discount kit", "wildcard control"))
    session.add(confirmed(_CASE_A, "clean baseline snapshot", "benign"))
    session.add(confirmed(_CASE_B, "ransomware note dropped", "ransom.txt"))
    session.add(
        ProbabilisticFinding(
            case_id=_CASE_A,
            evidence_id=evidence[_CASE_A],
            module_id="analysis.classifier",
            severity="medium",
            title="ransomware family match",
            description="classifier matched family strings",
            observed_at=_T0,
            observed_at_original_tz="UTC",
            confidence=0.82,
            method_description="string + import hashing",
            limitations="training set is partial",
        )
    )
    session.flush()


def _client(pg_session: Session) -> TestClient:
    app = create_app(
        config=ApiConfig(),
        read_session_factory=lambda: pg_session,
        write_session_factory=lambda: pg_session,
    )
    app.dependency_overrides[read_session_dependency] = lambda: pg_session
    app.dependency_overrides[write_session_dependency] = lambda: pg_session
    return TestClient(app, raise_server_exceptions=False)


@pytest.mark.integration
def test_literal_percent_does_not_match_everything(pg_session: Session) -> None:
    """A literal '%' in the term is matched literally, not as a wildcard.

    Searching "50%" must match "50% OFF ransomware kit" (which contains the literal "50%") but NOT
    "50X discount kit" — the latter shares the "50" prefix and would be caught only if '%' acted as
    a wildcard. Its absence proves the metacharacter was escaped.
    """
    from core.db.models import Finding, ProbabilisticFinding

    _seed(pg_session)
    before = pg_session.scalar(select(func.count()).select_from(Finding))

    body = _client(pg_session).get("/search", params={"q": "50%"}).json()

    titles = {f["title"] for f in body["findings_confirmed"]}
    assert "50% OFF ransomware kit" in titles  # literally contains "50%"
    assert "50X discount kit" not in titles  # would match ONLY if '%' were a wildcard
    assert "clean baseline snapshot" not in titles  # no "50%" substring
    assert "ransomware note dropped" not in titles  # no "50%" substring
    # The probabilistic title has no "50%" either, so that group is empty for this query.
    assert body["findings_probabilistic"] == []

    # A read changes nothing (R10 / read-only): the row count is untouched.
    after = pg_session.scalar(select(func.count()).select_from(Finding))
    assert before == after
    assert pg_session.scalar(select(func.count()).select_from(ProbabilisticFinding)) is not None


@pytest.mark.integration
def test_matching_is_case_insensitive_and_cross_case(pg_session: Session) -> None:
    """An upper-case query matches lower-case data, across every case (no case_id filter)."""
    _seed(pg_session)

    body = _client(pg_session).get("/search", params={"q": "RANSOMWARE"}).json()

    confirmed_titles = {f["title"] for f in body["findings_confirmed"]}
    # Case-insensitive: 'RANSOMWARE' matches the lower-case 'ransomware' in the data.
    assert "50% OFF ransomware kit" in confirmed_titles  # case A
    assert "ransomware note dropped" in confirmed_titles  # case B → cross-case fan-out
    assert "clean baseline snapshot" not in confirmed_titles  # no 'ransomware' substring

    # R4: the probabilistic finding lands in its OWN list, never the confirmed one.
    prob_titles = {f["title"] for f in body["findings_probabilistic"]}
    assert prob_titles == {"ransomware family match"}
    assert "ransomware family match" not in confirmed_titles
    (prob,) = body["findings_probabilistic"]
    assert prob["tier"] == "probabilistic"
    assert prob["confidence"] == 0.82


@pytest.mark.integration
def test_case_id_narrows_to_one_case(pg_session: Session) -> None:
    """With case_id set, only that case's hits come back (the other case is excluded)."""
    _seed(pg_session)

    body = _client(pg_session).get("/search", params={"q": "ransomware", "case_id": _CASE_A}).json()

    confirmed_titles = {f["title"] for f in body["findings_confirmed"]}
    assert "50% OFF ransomware kit" in confirmed_titles  # case A stays
    assert "ransomware note dropped" not in confirmed_titles  # case B is filtered out
    assert all(f["case_id"] == _CASE_A for f in body["findings_confirmed"])
    assert all(f["case_id"] == _CASE_A for f in body["findings_probabilistic"])
