"""Real-Postgres tests for cross-case EXACT match — the ``=`` semantics a fake session cannot prove.

A fake ``scalars`` ignores the WHERE clause, so it cannot prove that ``normalized_value = :key``
matches EXACTLY (no substring). That is a PostgreSQL behaviour, asserted here on real rows:
"evil.example" matches the stored Domain but NOT the near-miss "evil.example.com" (a substring
search WOULD have caught it) — the no-false-positives guarantee. Casing normalization
("EVIL.EXAMPLE" still matches) and R4 tier on each hit are exercised too. Skips (never fails) when
Postgres is unavailable. All data is seeded in a rolled-back transaction, so committed data is
untouched (see ``test_search_integration.py`` for the target-database + savepoint safety notes).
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
_CASE = 990731
_T0 = datetime(2026, 5, 1, 8, tzinfo=UTC)

# The empty-string SHA-256 (public knowledge; the value seed case 700001 stores) — not a secret.
_HASH = (
    "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"  # pragma: allowlist secret
)


def _db_url() -> str | None:
    return os.environ.get("QAIF_TEST_DATABASE_URL") or os.environ.get("DATABASE_URL")


@pytest.fixture
def pg_session() -> Iterator[Session]:
    url = _db_url()
    if not url:
        pytest.skip("set QAIF_TEST_DATABASE_URL/DATABASE_URL to run the live match test")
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
    from core.db.models import Entity

    session.add(
        Case(
            id=_CASE,
            case_number="MATCH-A",
            title="match case",
            classification="restricted",
            opened_at=_T0,
            opened_by="tester",
        )
    )
    session.flush()

    def entity(entity_type: str, value: str, *, confidence: float | None) -> None:
        session.add(
            Entity(
                case_id=_CASE,
                entity_type=entity_type,
                value=value,
                normalized_value=value,  # already normalized (lower-case) for these fixtures
                first_seen=_T0,
                first_seen_original_tz="UTC",
                last_seen=_T0,
                last_seen_original_tz="UTC",
                source_module="analysis.ioc",
                attributes={},
                confidence=confidence,
            )
        )

    entity("Domain", "evil.example", confidence=None)  # the exact target (confirmed)
    entity("FileHash", _HASH, confidence=None)  # confirmed
    # NEAR-MISSES a substring search would wrongly catch — exact ``=`` must NOT.
    entity("Domain", "evil.example.com", confidence=None)
    entity("Domain", "notevil.example", confidence=0.5)  # probabilistic, still a near-miss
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
def test_exact_match_hits_the_domain_and_not_the_near_misses(pg_session: Session) -> None:
    """evil.example matches the exact Domain (confirmed) and NEVER the evil.example.com /
    notevil.example near-misses a substring search would catch — the no-false-positive proof.
    """
    from core.db.models import Entity

    _seed(pg_session)
    before = pg_session.scalar(select(func.count()).select_from(Entity))

    body = _client(pg_session).get("/match", params={"indicator": "evil.example"}).json()

    assert body["normalized"] == "evil.example"
    assert body["detected_type"] == "domain"
    values = {m["matched_value"] for m in body["matches"]}
    assert values == {"evil.example"}  # EXACT — the near-misses are absent
    assert "evil.example.com" not in values
    assert "notevil.example" not in values
    hit = body["matches"][0]
    assert hit["case_id"] == _CASE
    assert hit["case_title"] == "match case"
    assert hit["entity_type"] == "Domain"
    assert hit["tier"] == "confirmed"  # R4: no confidence ⇒ confirmed

    # SELECT-only: nothing was written.
    assert pg_session.scalar(select(func.count()).select_from(Entity)) == before


@pytest.mark.integration
def test_casing_variant_still_matches(pg_session: Session) -> None:
    """ "EVIL.EXAMPLE" normalizes to "evil.example" and matches the stored Domain."""
    _seed(pg_session)
    body = _client(pg_session).get("/match", params={"indicator": "EVIL.EXAMPLE"}).json()
    assert body["match_count"] == 1
    assert body["matches"][0]["matched_value"] == "evil.example"


@pytest.mark.integration
def test_hash_matches_exactly(pg_session: Session) -> None:
    """The stored FileHash matches on exact (lower-cased) normalized value."""
    _seed(pg_session)
    body = _client(pg_session).get("/match", params={"indicator": _HASH.upper()}).json()
    assert body["match_count"] == 1
    assert body["matches"][0]["entity_type"] == "FileHash"


@pytest.mark.integration
def test_near_miss_indicator_matches_only_itself(pg_session: Session) -> None:
    """ "evil.example.com" matches its OWN stored Domain only — proving exactness cuts both ways."""
    _seed(pg_session)
    body = _client(pg_session).get("/match", params={"indicator": "evil.example.com"}).json()
    assert {m["matched_value"] for m in body["matches"]} == {"evil.example.com"}


@pytest.mark.integration
def test_absent_indicator_is_zero(pg_session: Session) -> None:
    """An indicator present in NO case matches nothing — a clean zero, never a 500."""
    _seed(pg_session)
    body = _client(pg_session).get("/match", params={"indicator": "1.2.3.4"}).json()
    assert body["match_count"] == 0
    assert body["matches"] == []
