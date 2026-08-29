"""Tests for the live crypto funds-flow seed (``scripts.seed_crypto_trace``).

The seed is exercised here with a FAKE trace module so the automated suite makes NO
network call — the live Etherscan trace happens only when the script is RUN, never
during pytest. These tests prove the forensic-integrity properties the stored trace
must hold:

* idempotency — a re-run is a clean INSERT-only no-op (R3-safe, no duplicate rows);
* R4 — every stored trace entity and FUNDED relationship is probabilistic (has a
  confidence), and confidence decays with hop distance;
* R8 — stored timestamps are tz-aware UTC and carry their original zone;
* R2/R3 — the crypto-reference evidence has a real SHA-256 and an append-only,
  hash-verifiable ACQUIRED->ANALYZED custody chain.

They need the PostgreSQL ``core`` container (the schema's CHECK constraints, the
custody append-only trigger, and the advisory lock cannot be faithfully emulated).
"""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from core.contracts import (
    Entity as ContractEntity,
)
from core.contracts import (
    EntityType,
    ModuleResult,
    RelationshipType,
)
from core.contracts import (
    Finding as ContractFinding,
)
from core.contracts import (
    Relationship as ContractRelationship,
)
from core.db.models import Entity, Evidence, ProbabilisticFinding, Relationship
from core.evidence.custody import verify_chain
from core.evidence.models import ChainOfCustody, CustodyAction
from scripts.seed_crypto_trace import DEMO_CASE_ID, seed_crypto_trace

# A real-looking public address for the counterparty (not a secret — a test fixture value).
_SEED_ADDR = "0x35fB6f6DB4fb05e6A4cE86f2C93691425626d4b1"  # pragma: allowlist secret
_HOP1_ADDR = "0x1111111111111111111111111111111111111111"  # pragma: allowlist secret
_TXID = "0x" + "ab" * 32  # pragma: allowlist secret

_T0 = datetime(2026, 5, 1, 7, 20, 0, tzinfo=UTC)
_T1 = datetime(2026, 5, 1, 7, 25, 0, tzinfo=UTC)


def _fake_result() -> ModuleResult:
    """A self-consistent probabilistic trace: seed wallet FUNDED a hop-1 wallet in one tx."""
    seed_wallet = ContractEntity(
        entity_type=EntityType.WALLET,
        value=_SEED_ADDR,
        first_seen=_T0,
        last_seen=_T0,
        source_module="analysis.crypto",
        confidence=0.6,  # hop 0
        attributes={"chain": "ethereum", "distance_hops": 0},
    )
    hop1_wallet = ContractEntity(
        entity_type=EntityType.WALLET,
        value=_HOP1_ADDR,
        first_seen=_T1,
        last_seen=_T1,
        source_module="analysis.crypto",
        confidence=0.51,  # hop 1 — strictly lower than hop 0
        attributes={"chain": "ethereum", "distance_hops": 1},
    )
    transaction = ContractEntity(
        entity_type=EntityType.TRANSACTION,
        value=_TXID,
        first_seen=_T1,
        last_seen=_T1,
        source_module="analysis.crypto",
        confidence=0.51,
        attributes={"chain": "ethereum", "amount": "1.5", "distance_hops": 1},
    )
    funded = ContractRelationship(
        source=seed_wallet,
        target=hop1_wallet,
        relationship_type=RelationshipType.FUNDED,
        timestamp=_T1,
        source_module="analysis.crypto",
        evidence_id=_TXID,  # the module cites the on-chain txid as the edge's provenance
        confidence=0.51,
    )
    finding = ContractFinding(
        summary="Traced ethereum funds both from the seed to depth 2: 2 addresses, 1 hop.",
        timestamp=_T0,
        evidence_id="EV",
        module_id="analysis.crypto",
        output_type="probabilistic",
        confidence=0.6,
        method_description="in-house breadth-first traversal of the ethereum transaction graph",
        limitations="an address is not a person; confidence decays with hop distance",
    )
    return ModuleResult(
        output_type="probabilistic",
        entities=[seed_wallet, hop1_wallet, transaction],
        relationships=[funded],
        findings=[finding],
    )


class _FakeModule:
    """A stand-in for CryptoTraceModule that returns a fixed trace and counts calls."""

    module_id = "analysis.crypto"
    module_version = "1.0.0"
    output_type = "probabilistic"

    def __init__(self, result: ModuleResult) -> None:
        self._result = result
        self.calls = 0

    def analyze(self, evidence: object, workdir: object, progress: object = None) -> ModuleResult:
        self.calls += 1
        return self._result


def _count(session: Session, model: type, *conds: object) -> int:
    return int(
        session.scalar(
            select(func.count()).select_from(model).where(model.case_id == DEMO_CASE_ID, *conds)
        )
        or 0
    )


def test_ingest_is_idempotent(db_session: Session, tmp_path: Path) -> None:
    """A second run is a clean no-op: no new rows, and the live trace is NOT re-run (R3)."""
    module = _FakeModule(_fake_result())

    first = seed_crypto_trace(db_session, module=module, workdir=tmp_path / "run1")
    assert first.created is True
    assert module.calls == 1

    entities_after_first = _count(db_session, Entity)
    rels_after_first = _count(db_session, Relationship)
    findings_after_first = _count(db_session, ProbabilisticFinding)
    evidence_after_first = _count(db_session, Evidence)
    custody_after_first = int(
        db_session.scalar(
            select(func.count())
            .select_from(ChainOfCustody)
            .where(ChainOfCustody.evidence_id == first.evidence_id)
        )
        or 0
    )

    second = seed_crypto_trace(db_session, module=module, workdir=tmp_path / "run2")

    assert second.created is False
    assert second.evidence_id == first.evidence_id
    assert module.calls == 1  # the fake trace was NOT invoked again (no live call on re-run)
    assert _count(db_session, Entity) == entities_after_first
    assert _count(db_session, Relationship) == rels_after_first
    assert _count(db_session, ProbabilisticFinding) == findings_after_first
    assert _count(db_session, Evidence) == evidence_after_first
    # Append-only custody (R3) is never re-appended on a no-op re-run.
    custody_after_second = int(
        db_session.scalar(
            select(func.count())
            .select_from(ChainOfCustody)
            .where(ChainOfCustody.evidence_id == first.evidence_id)
        )
        or 0
    )
    assert custody_after_second == custody_after_first


def test_trace_entities_and_edges_are_probabilistic(db_session: Session, tmp_path: Path) -> None:
    """R4: every stored Wallet/Transaction entity and FUNDED edge carries a confidence."""
    seed_crypto_trace(db_session, module=_FakeModule(_fake_result()), workdir=tmp_path)

    wallets = list(
        db_session.scalars(
            select(Entity).where(Entity.case_id == DEMO_CASE_ID, Entity.entity_type == "Wallet")
        )
    )
    transactions = list(
        db_session.scalars(
            select(Entity).where(
                Entity.case_id == DEMO_CASE_ID, Entity.entity_type == "Transaction"
            )
        )
    )
    edges = list(
        db_session.scalars(
            select(Relationship).where(
                Relationship.case_id == DEMO_CASE_ID, Relationship.rel_type == "FUNDED"
            )
        )
    )

    assert wallets and transactions and edges
    for row in (*wallets, *transactions):
        assert row.confidence is not None
        assert 0.0 <= row.confidence <= 1.0
    for edge in edges:
        assert edge.confidence is not None

    # Confidence decays with hop distance (deeper hop => strictly lower confidence).
    by_hop = {int(w.attributes["distance_hops"]): w.confidence for w in wallets}
    assert by_hop[0] is not None and by_hop[1] is not None
    assert by_hop[1] < by_hop[0]


def test_timestamps_are_utc_with_original_tz(db_session: Session, tmp_path: Path) -> None:
    """R8: stored timestamps are tz-aware UTC and carry their original zone."""
    seed_crypto_trace(db_session, module=_FakeModule(_fake_result()), workdir=tmp_path)

    wallet = db_session.scalar(
        select(Entity).where(Entity.case_id == DEMO_CASE_ID, Entity.entity_type == "Wallet")
    )
    assert wallet is not None
    assert wallet.first_seen.utcoffset() == datetime(2026, 1, 1, tzinfo=UTC).utcoffset()
    assert wallet.first_seen_original_tz == "UTC"
    assert wallet.last_seen_original_tz == "UTC"

    edge = db_session.scalar(
        select(Relationship).where(
            Relationship.case_id == DEMO_CASE_ID, Relationship.rel_type == "FUNDED"
        )
    )
    assert edge is not None
    assert edge.observed_at.tzinfo is not None
    assert edge.observed_at.utcoffset() == datetime(2026, 1, 1, tzinfo=UTC).utcoffset()
    assert edge.observed_at_original_tz == "UTC"


def test_reference_evidence_has_sha256_and_custody_chain(
    db_session: Session, tmp_path: Path
) -> None:
    """R2/R3: the crypto reference has a real SHA-256 and a verifiable append-only custody chain."""
    result = seed_crypto_trace(db_session, module=_FakeModule(_fake_result()), workdir=tmp_path)

    evidence = db_session.get(Evidence, result.evidence_id)
    assert evidence is not None
    # R2: a 64-char lowercase-hex SHA-256, matching what the seed reported.
    assert len(evidence.sha256) == 64
    assert all(ch in "0123456789abcdef" for ch in evidence.sha256)
    assert evidence.sha256 == result.sha256

    # R3: an ACQUIRED -> ANALYZED chain that verifies from the stored rows alone.
    entries = list(
        db_session.scalars(
            select(ChainOfCustody)
            .where(ChainOfCustody.evidence_id == result.evidence_id)
            .order_by(ChainOfCustody.id.asc())
        )
    )
    assert [e.action for e in entries] == [
        CustodyAction.ACQUIRED.value,
        CustodyAction.ANALYZED.value,
    ]
    report = verify_chain(db_session, result.evidence_id)
    assert report.valid is True
    assert report.entries_checked == 2
