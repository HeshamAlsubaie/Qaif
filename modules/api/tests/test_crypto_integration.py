"""Real-Postgres test for GET /cases/{id}/crypto — the JSONB round-trip a fake session can't prove.

The shaping and isolation logic is unit-tested with a fake session (``test_crypto_route.py``); this
proves the SAME shape survives a real store+read: the trace's ``distance_hops``/``amount`` and the
``input_addresses``/``output_addresses`` JSONB lists round-trip through Postgres, non-crypto rows in
the same case are excluded, and a case with no trace reads back a clean empty structure. All data is
seeded in a rolled-back savepoint, so committed data is never touched. Skips when Postgres is down.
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
_EMPTY_CASE = 990732
_T0 = datetime(2026, 5, 1, 9, tzinfo=UTC)
_BLOCK1 = datetime(2022, 5, 5, 7, 37, 10, tzinfo=UTC)
_BLOCK2 = datetime(2022, 6, 1, 12, 0, 0, tzinfo=UTC)

_OFAC = "0x35fB6f6DB4fb05e6A4cE86f2C93691425626d4b1"  # pragma: allowlist secret
_W1 = "0x1111111111111111111111111111111111111111"  # pragma: allowlist secret
_W2 = "0x2222222222222222222222222222222222222222"  # pragma: allowlist secret
_TX1 = "0x" + "ab" * 32  # pragma: allowlist secret
_TX2 = "0x" + "cd" * 32  # pragma: allowlist secret


def _db_url() -> str | None:
    return os.environ.get("QAIF_TEST_DATABASE_URL") or os.environ.get("DATABASE_URL")


@pytest.fixture
def pg_session() -> Iterator[Session]:
    url = _db_url()
    if not url:
        pytest.skip("set QAIF_TEST_DATABASE_URL/DATABASE_URL to run the live crypto-route test")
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
    from core.db.models import Entity, Evidence, ProbabilisticFinding, Relationship

    for cid in (_CASE, _EMPTY_CASE):
        session.add(
            Case(
                id=cid,
                case_number=f"CRYPTO-{cid}",
                title="crypto route case",
                classification="restricted",
                opened_at=_T0,
                opened_by="tester",
            )
        )
    session.flush()

    reference = Evidence(
        case_id=_CASE,
        original_filename="ofac-lazarus-wallet.crypto-ref.json",
        evidence_type="crypto-reference",
        sha256="1" * 64,
        size_bytes=128,
        storage_uri="s3://qaif-demo/ref.json",
        storage_version_id="ver-1",
        acquired_at=_T0,
        acquired_at_original_tz="UTC",
        acquired_by="tester",
        source_description="OFAC SDN-listed address (Lazarus/DPRK-associated), sanctions data",
    )
    session.add(reference)
    session.flush()

    def wallet(value: str, hop: int, confidence: float) -> Entity:
        return Entity(
            case_id=_CASE,
            entity_type="Wallet",
            value=value,
            normalized_value=value,
            first_seen=_BLOCK1,
            first_seen_original_tz="UTC",
            last_seen=_BLOCK1,
            last_seen_original_tz="UTC",
            source_module="analysis.crypto",
            attributes={"chain": "ethereum", "distance_hops": hop},
            confidence=confidence,
        )

    def tx(
        txid: str, hop: int, amount: str, src: str, dst: str, when: datetime, conf: float
    ) -> Entity:
        return Entity(
            case_id=_CASE,
            entity_type="Transaction",
            value=txid,
            normalized_value=txid,
            first_seen=when,
            first_seen_original_tz="UTC",
            last_seen=when,
            last_seen_original_tz="UTC",
            source_module="analysis.crypto",
            attributes={
                "chain": "ethereum",
                "amount": amount,
                "distance_hops": hop,
                "input_addresses": [src],
                "output_addresses": [dst],
            },
            confidence=conf,
        )

    origin = wallet(_OFAC, 0, 0.6)
    w1 = wallet(_W1, 1, 0.51)
    w2 = wallet(_W2, 2, 0.4335)
    # A crypto Wallet with NO distance_hops and a non-crypto Domain — both must be excluded.
    standalone = Entity(
        case_id=_CASE,
        entity_type="Wallet",
        value="0x8576aCC5C05D6Ce88f4e49bf65BDF0C62F91353C",  # pragma: allowlist secret
        normalized_value="0x8576aCC5C05D6Ce88f4e49bf65BDF0C62F91353C",  # pragma: allowlist secret
        first_seen=_T0,
        first_seen_original_tz="UTC",
        last_seen=_T0,
        last_seen_original_tz="UTC",
        source_module="analysis.crypto",
        attributes={},
        confidence=0.6,
    )
    domain = Entity(
        case_id=_CASE,
        entity_type="Domain",
        value="evil.example",
        normalized_value="evil.example",
        first_seen=_T0,
        first_seen_original_tz="UTC",
        last_seen=_T0,
        last_seen_original_tz="UTC",
        source_module="analysis.ioc",
        attributes={},
        confidence=None,
    )
    session.add_all([origin, w1, w2, standalone, domain])
    session.flush()

    session.add_all(
        [
            tx(_TX1, 1, "1.5", _OFAC, _W1, _BLOCK1, 0.51),
            tx(_TX2, 2, "0.75", _W1, _W2, _BLOCK2, 0.4335),
            Relationship(
                case_id=_CASE,
                source_entity_id=origin.id,
                target_entity_id=w1.id,
                rel_type="FUNDED",
                observed_at=_BLOCK1,
                observed_at_original_tz="UTC",
                source_module="analysis.crypto",
                evidence_id=reference.id,
                confidence=0.51,
            ),
            Relationship(
                case_id=_CASE,
                source_entity_id=w1.id,
                target_entity_id=w2.id,
                rel_type="FUNDED",
                observed_at=_BLOCK2,
                observed_at_original_tz="UTC",
                source_module="analysis.crypto",
                evidence_id=reference.id,
                confidence=0.4335,
            ),
        ]
    )

    def prob(module_id: str, title: str, description: str, conf: float) -> ProbabilisticFinding:
        return ProbabilisticFinding(
            case_id=_CASE,
            evidence_id=reference.id,
            module_id=module_id,
            severity="medium",
            title=title,
            description=description,
            observed_at=_T0,
            observed_at_original_tz="UTC",
            confidence=conf,
            method_description="in-house breadth-first traversal",
            limitations="an address is not a person; confidence decays with hop distance",
        )

    session.add_all(
        [
            prob(
                "analysis.crypto",
                "[crypto funds-flow] Traced ethereum funds both to depth 2",
                "A probabilistic funds-flow reconstruction — an indicator, not confirmed evidence.",
                0.6,
            ),
            prob(
                "analysis.crypto",
                "[crypto funds-flow] Breadth truncation at 0x1aff… (hop 1, forward)",
                "Some branches were NOT followed — this trace is not exhaustive at that node.",
                0.51,
            ),
            prob("analysis.classifier", "Likely Conti-family sample", "family strings", 0.82),
        ]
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
def test_crypto_trace_round_trips_and_isolates(pg_session: Session) -> None:
    """The stored trace reads back shaped, JSONB address lists intact, non-crypto excluded."""
    from core.db.models import Entity

    _seed(pg_session)
    before = pg_session.scalar(select(func.count()).select_from(Entity))

    body = _client(pg_session).get(f"/cases/{_CASE}/crypto").json()

    assert body["present"] is True
    assert body["origin"]["value"] == _OFAC
    assert "OFAC" in body["origin"]["sanction_provenance"]

    # Only the 3 traced wallets — the no-hop wallet and the domain are excluded.
    assert [w["value"] for w in body["wallets"]] == [_OFAC, _W1, _W2]
    assert [w["hop"] for w in body["wallets"]] == [0, 1, 2]

    # JSONB address lists survived the round-trip and drive the flow.
    tx1 = next(t for t in body["transactions"] if t["txid"] == _TX1)
    assert tx1["source_addresses"] == [_OFAC]
    assert tx1["target_addresses"] == [_W1]
    assert tx1["amount"] == "1.5"
    assert tx1["original_tz"] == "UTC"

    assert body["summary"] == {
        "total_wallets": 3,
        "total_transactions": 2,
        "total_funded_edges": 2,
        "max_hop": 2,
        "truncation_findings": 1,
        "finding_count": 2,
    }
    # Everything probabilistic with a confidence (R4).
    assert all(w["confidence"] is not None for w in body["wallets"])
    assert all(t["confidence"] is not None for t in body["transactions"])
    assert all(f["tier"] == "probabilistic" for f in body["findings"])

    # A read changes nothing.
    assert pg_session.scalar(select(func.count()).select_from(Entity)) == before


@pytest.mark.integration
def test_crypto_trace_empty_case_reads_clean_empty(pg_session: Session) -> None:
    """A real case with no crypto trace reads back a clean empty structure (present=False)."""
    _seed(pg_session)
    body = _client(pg_session).get(f"/cases/{_EMPTY_CASE}/crypto").json()
    assert body["present"] is False
    assert body["origin"] is None
    assert body["wallets"] == []
    assert body["transactions"] == []
    assert body["summary"]["total_wallets"] == 0
