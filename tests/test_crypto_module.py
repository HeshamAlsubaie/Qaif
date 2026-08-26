"""Tests for the crypto-tracing analysis module (modules.analysis.crypto).

Backends are mocked for unit tests: a fake data source returns normalized
transactions, so the in-house traversal engine, the caps, the fallback, the cache,
and the entity/relationship mapping are all exercised without a live explorer.
Every claim the task makes has a test that proves it:

* the hard depth cap stops a trace at the ceiling;
* a breadth truncation is RECORDED, never silent;
* the fallback engages on primary error/rate-limit (Blockstream is primary,
  the authenticated Blockchain.com gateway is the fallback);
* a re-run hits cache and makes zero network calls;
* Wallet normalization delegates to the shared contract (BTC + EIP-55);
* a probabilistic entity without confidence is rejected by the contract;
* every Finding lands in the probabilistic tier with method + limitations;
* FUNDED relationships carry the txid as evidence_id;
* no wallet is emitted with an exchange/mixer/service label.

Integration tests (``@pytest.mark.integration``) run shallow real traces against the
live explorers — Blockstream (primary), the authenticated Blockchain.com gateway
(keyed fallback), and Etherscan V2 (EVM). They are deselected by default and skip
unless public reference addresses (and, for the keyed paths, real API keys) are set.
"""

from __future__ import annotations

import contextlib
import io
import os
import urllib.error
from datetime import UTC, datetime
from decimal import Decimal
from pathlib import Path
from typing import Any

import pytest

from core.contracts import (
    Entity,
    EntityType,
    ForensicModule,
    ModuleRegistry,
    ModuleResult,
    RelationshipType,
    normalize_value,
    validate_result,
)
from core.contracts.relationship import Relationship
from core.evidence.view import EvidenceView
from modules.analysis.crypto import (
    BlockchainComSource,
    BlockstreamSource,
    CachingWalletSource,
    CryptoTraceConfig,
    CryptoTraceModule,
    DataSourceError,
    Direction,
    EtherscanSource,
    EtherscanTruncation,
    FallbackBitcoinSource,
    NormalizedTx,
    RateLimitedError,
    RateLimiter,
    ReferenceError,
    ResponseCache,
    TraversalEngine,
    TxIO,
    build_module,
)
from modules.analysis.crypto.cache import cache_key
from modules.analysis.crypto.datasource import tx_from_dict, tx_to_dict
from modules.analysis.crypto.http import JsonHttpClient

# --- synthetic (non-real) test values --------------------------------------
# Bitcoin-style labels are opaque strings (the Wallet normalizer preserves them);
# EVM addresses are synthetic hex patterns, never real-case addresses. The EIP-55
# expectation is COMPUTED from the shared contract, never hardcoded.
_EVM_SEED = "0x" + "ab" * 20  # pragma: allowlist secret
_EVM_CP = "0x" + "cd" * 20  # pragma: allowlist secret
_TS = datetime(2024, 3, 1, 12, 0, tzinfo=UTC)


def _tx(
    txid: str,
    inputs: list[tuple[str | None, str]],
    outputs: list[tuple[str | None, str]],
    *,
    chain: str = "bitcoin",
    ts: datetime | None = _TS,
) -> NormalizedTx:
    return NormalizedTx(
        txid=txid,
        timestamp=ts,
        inputs=tuple(TxIO(a, Decimal(v)) for a, v in inputs),
        outputs=tuple(TxIO(a, Decimal(v)) for a, v in outputs),
        chain=chain,
    )


class FakeSource:
    """An in-memory WalletDataSource that counts calls (for the cache test)."""

    def __init__(
        self,
        chain: str,
        by_address: dict[str, list[NormalizedTx]],
        by_txid: dict[str, NormalizedTx] | None = None,
    ) -> None:
        self.chain = chain
        self._by_address = by_address
        self._by_txid = by_txid or {}
        self.calls = 0
        self.tx_calls = 0

    def address_transactions(self, address: str) -> list[NormalizedTx]:
        self.calls += 1
        return list(self._by_address.get(address, []))

    def transaction(self, txid: str) -> NormalizedTx:
        self.tx_calls += 1
        return self._by_txid[txid]


class FakeHttp:
    """A JsonHttpClient stand-in returning queued payloads and recording calls."""

    def __init__(self, payloads: list[Any]) -> None:
        self._payloads = list(payloads)
        self.urls: list[str] = []
        self.bodies: list[Any] = []
        self.headers: list[dict[str, str]] = []

    def get_json(self, url: str) -> Any:
        self.urls.append(url)
        return self._payloads.pop(0)

    def post_json(
        self, url: str, body: dict[str, Any], extra_headers: dict[str, str] | None = None
    ) -> Any:
        self.urls.append(url)
        self.bodies.append(body)
        self.headers.append(extra_headers or {})
        return self._payloads.pop(0)


def _wallet_normalizer(address: str) -> str:
    return normalize_value(EntityType.WALLET, address)


def _engine(source: Any, *, breadth_cap: int = 25, progress: Any = None) -> TraversalEngine:
    return TraversalEngine(source, _wallet_normalizer, breadth_cap, progress)


def _evidence(tmp_path: Path, reference: str, *, evidence_type: str = "crypto") -> EvidenceView:
    ref = tmp_path / "ref.txt"
    ref.write_text(reference, encoding="utf-8")
    return EvidenceView(
        evidence_id="EV-C",
        sha256="a" * 64,
        copy_path=ref,
        original_filename="ref.txt",
        evidence_type=evidence_type,
        size_bytes=ref.stat().st_size,
    )


def _wallets(result: ModuleResult) -> list[Entity]:
    return [e for e in result.entities if e.entity_type is EntityType.WALLET]


def _transactions(result: ModuleResult) -> list[Entity]:
    return [e for e in result.entities if e.entity_type is EntityType.TRANSACTION]


# --- the hard depth cap -----------------------------------------------------


def test_depth_cap_stops_trace_at_the_cap() -> None:
    # A 7-long linear chain a0 -> a1 -> ... requested to depth 10, but the config
    # ceiling is 5. Traversal must stop at hop 5 and never reach a6/a7.
    chain = {f"a{i}": [_tx(f"t{i}", [(f"a{i}", "1")], [(f"a{i + 1}", "1")])] for i in range(7)}
    engine = _engine(FakeSource("bitcoin", chain))
    result = engine.trace(["a0"], Direction.FORWARD, max_depth=5)
    hops = {node.address: node.hop for node in result.nodes}
    assert max(hops.values()) == 5  # deepest reached is exactly the cap
    assert "a5" in hops and "a6" not in hops and "a7" not in hops
    assert all(edge.hop <= 5 for edge in result.edges)
    assert len(result.edges) == 5


def test_config_clamps_requested_depth_beyond_absolute_max() -> None:
    config = CryptoTraceConfig(default_depth=5, absolute_max_depth=5)
    assert config.resolved_depth(10) == 5  # clamped down to the enforced ceiling
    assert config.resolved_depth(None) == 5  # default
    assert config.resolved_depth(3) == 3  # honoured when under the ceiling
    assert config.resolved_depth(0) == 1  # floored to a real hop


def test_config_rejects_incoherent_caps() -> None:
    with pytest.raises(ValueError, match="absolute_max_depth"):
        CryptoTraceConfig(absolute_max_depth=0)
    with pytest.raises(ValueError, match="default_depth must not exceed"):
        CryptoTraceConfig(default_depth=9, absolute_max_depth=5)
    with pytest.raises(ValueError, match="breadth_cap"):
        CryptoTraceConfig(breadth_cap=0)
    with pytest.raises(ValueError, match="default_depth must be"):
        CryptoTraceConfig(default_depth=0)


# --- breadth truncation is recorded, not silent ----------------------------


def test_breadth_truncation_is_recorded_not_silent() -> None:
    # One transaction fans the seed out to 10 counterparties; the breadth cap is 3.
    outs = [(f"o{i}", "1") for i in range(10)]
    chain = {"seed": [_tx("fan", [("seed", "10")], outs)]}
    engine = _engine(FakeSource("bitcoin", chain), breadth_cap=3)
    result = engine.trace(["seed"], Direction.FORWARD, max_depth=2)
    assert result.truncations, "a truncation marker must be recorded"
    marker = result.truncations[0]
    assert marker.address == "seed"
    assert marker.counterparties_seen == 10
    assert marker.counterparties_expanded == 3
    # Exactly the cap was expanded — the branches were capped, not all dropped.
    assert len([e for e in result.edges if e.source == "seed"]) == 3


def test_breadth_truncation_surfaces_as_a_finding(tmp_path: Path) -> None:
    outs = [(f"o{i}", "1") for i in range(10)]
    source = FakeSource("bitcoin", {"seed": [_tx("fan", [("seed", "10")], outs)]})
    module = CryptoTraceModule(CryptoTraceConfig(breadth_cap=3), bitcoin_source=source)
    result = module.analyze(_evidence(tmp_path, "seed"), tmp_path)
    truncation_findings = [f for f in result.findings if "truncation" in f.summary.lower()]
    assert truncation_findings
    assert "not followed" in truncation_findings[0].summary.lower()
    assert truncation_findings[0].output_type == "probabilistic"


# --- the keyless fallback engages ------------------------------------------


class _BoomSource:
    chain = "bitcoin"

    def __init__(self, exc: Exception) -> None:
        self._exc = exc

    def address_transactions(self, address: str) -> list[NormalizedTx]:
        raise self._exc

    def transaction(self, txid: str) -> NormalizedTx:
        raise self._exc


@pytest.mark.parametrize("exc", [RateLimitedError("429"), DataSourceError("boom")])
def test_blockstream_fallback_engages_on_primary_failure(exc: Exception) -> None:
    fallback = FakeSource("bitcoin", {"addr": [_tx("t", [("addr", "1")], [("dst", "1")])]})
    source = FallbackBitcoinSource(_BoomSource(exc), fallback)
    txs = source.address_transactions("addr")
    assert txs and txs[0].txid == "t"  # served by the fallback
    assert source.fallback_events and "used fallback" in source.fallback_events[0]


def test_fallback_records_and_surfaces_in_a_finding(tmp_path: Path) -> None:
    fallback = FakeSource("bitcoin", {"addr": [_tx("t", [("addr", "1")], [("dst", "1")])]})
    inner = FallbackBitcoinSource(_BoomSource(RateLimitedError("429")), fallback)
    cached = CachingWalletSource(inner, ResponseCache(tmp_path / "c", 3600))
    module = CryptoTraceModule(CryptoTraceConfig(), bitcoin_source=cached)
    result = module.analyze(_evidence(tmp_path, "addr"), tmp_path)
    assert any("fallback" in f.summary.lower() for f in result.findings)
    assert any(w.value == "dst" for w in _wallets(result))


def test_fallback_transaction_path_uses_fallback() -> None:
    tx = _tx("tx1", [("i", "1")], [("o", "1")])
    fallback = FakeSource("bitcoin", {}, by_txid={"tx1": tx})
    source = FallbackBitcoinSource(_BoomSource(DataSourceError("x")), fallback)
    assert source.transaction("tx1").txid == "tx1"
    assert source.fallback_events


# --- caching: a re-run makes zero network calls ----------------------------


def test_rerun_hits_cache_and_makes_zero_network_calls(tmp_path: Path) -> None:
    chain = {f"a{i}": [_tx(f"t{i}", [(f"a{i}", "1")], [(f"a{i + 1}", "1")])] for i in range(4)}
    inner = FakeSource("bitcoin", chain)
    cached = CachingWalletSource(inner, ResponseCache(tmp_path / "cache", ttl_seconds=3600))
    engine = _engine(cached)

    engine.trace(["a0"], Direction.FORWARD, max_depth=3)
    calls_after_first = inner.calls
    assert calls_after_first > 0  # the first run really queried the backend

    engine.trace(["a0"], Direction.FORWARD, max_depth=3)
    assert inner.calls == calls_after_first  # the re-run added ZERO network calls


def test_caching_source_caches_single_transaction(tmp_path: Path) -> None:
    tx = _tx("t", [("i", "1")], [("o", "1")])
    inner = FakeSource("bitcoin", {}, by_txid={"t": tx})
    cached = CachingWalletSource(inner, ResponseCache(tmp_path / "c", ttl_seconds=3600))
    assert cached.transaction("t").txid == "t"
    assert cached.transaction("t").txid == "t"  # served from cache
    assert inner.tx_calls == 1  # the backend was hit only once


def test_cache_round_trips_normalized_transactions() -> None:
    tx = NormalizedTx(
        txid="t",
        timestamp=_TS,
        inputs=(TxIO(None, Decimal("0.5")),),  # a None-address leg (e.g. coinbase)
        outputs=(TxIO("o", Decimal("0.5")),),
        chain="bitcoin",
    )
    restored = tx_from_dict(tx_to_dict(tx))
    assert restored == tx


def test_cache_key_is_stable_and_distinct() -> None:
    assert cache_key("bitcoin", "address", "x") == cache_key("bitcoin", "address", "x")
    assert cache_key("bitcoin", "address", "x") != cache_key("ethereum", "address", "x")


def test_response_cache_expires_after_ttl(tmp_path: Path) -> None:
    clock = {"t": 1000.0}
    cache = ResponseCache(tmp_path / "c", ttl_seconds=10, clock=lambda: clock["t"])
    cache.put("k", {"v": 1})
    assert cache.get("k") == {"v": 1}
    clock["t"] += 20
    assert cache.get("k") is None
    assert cache.get("missing") is None


def test_rate_limiter_sleeps_to_enforce_interval() -> None:
    slept: list[float] = []
    ticks = iter([0.0, 0.0, 0.2])
    limiter = RateLimiter(1.0, sleep=slept.append, clock=lambda: next(ticks))
    limiter.acquire()
    limiter.acquire()
    assert slept and slept[0] == pytest.approx(1.0)


def test_rate_limiter_backoff_sleeps() -> None:
    slept: list[float] = []
    limiter = RateLimiter(0.0, sleep=slept.append, clock=lambda: 0.0)
    limiter.backoff(2.0)
    assert slept == [2.0]


# --- Wallet normalization delegates to the shared contract ------------------


def test_wallet_normalization_delegates_to_contract_evm(tmp_path: Path) -> None:
    # A lowercase EVM address must normalize to the SAME EIP-55 checksum the shared
    # contract produces, so a wallet traced here correlates with the same wallet
    # seen in the dark web feed (2.7) — no local normalizer.
    source = FakeSource(
        "ethereum", {_EVM_SEED: [_tx("t", [(_EVM_SEED, "1")], [(_EVM_CP, "1")], chain="ethereum")]}
    )
    module = CryptoTraceModule(CryptoTraceConfig(evm_chain="ethereum"), evm_source=source)
    result = module.analyze(_evidence(tmp_path, _EVM_SEED), tmp_path)
    seed_wallet = next(w for w in _wallets(result) if w.value == _EVM_SEED)
    assert seed_wallet.normalized_value == normalize_value(EntityType.WALLET, _EVM_SEED)
    assert seed_wallet.normalized_value.startswith("0x")
    assert seed_wallet.normalized_value != _EVM_SEED  # checksum applied, not verbatim


def test_wallet_normalization_preserves_bitcoin_address(tmp_path: Path) -> None:
    source = FakeSource("bitcoin", {"bcSEED": [_tx("t", [("bcSEED", "1")], [("bcDST", "1")])]})
    module = CryptoTraceModule(CryptoTraceConfig(), bitcoin_source=source)
    result = module.analyze(_evidence(tmp_path, "bcSEED"), tmp_path)
    wallet = next(w for w in _wallets(result) if w.value == "bcSEED")
    # Base58/bech32 addresses are case-sensitive — preserved verbatim by the contract.
    assert wallet.normalized_value == "bcSEED"


# --- probabilistic output (R4) ---------------------------------------------


def test_probabilistic_entity_without_confidence_rejected_by_contract() -> None:
    now = datetime(2024, 1, 1, tzinfo=UTC)
    entity = Entity.model_validate(
        {
            "entity_type": EntityType.WALLET,
            "value": "bcX",
            "first_seen": now,
            "last_seen": now,
            "source_module": "analysis.crypto",
        }
    )
    assert entity.confidence is None
    with pytest.raises(ValueError, match="confidence"):
        validate_result(
            "probabilistic", ModuleResult(output_type="probabilistic", entities=[entity])
        )


def test_everything_carries_confidence(tmp_path: Path) -> None:
    chain = {
        "s": [_tx("t0", [("s", "1")], [("m", "1")])],
        "m": [_tx("t1", [("m", "1")], [("e", "1")])],
    }
    module = CryptoTraceModule(CryptoTraceConfig(), bitcoin_source=FakeSource("bitcoin", chain))
    result = module.analyze(_evidence(tmp_path, "s"), tmp_path)
    assert result.entities and result.relationships
    assert all(e.confidence is not None for e in result.entities)
    assert all(r.confidence is not None for r in result.relationships)
    validate_result("probabilistic", result)  # passes


def test_confidence_decays_with_hop_distance() -> None:
    config = CryptoTraceConfig(base_confidence=0.6, hop_decay=0.5, min_confidence=0.05)
    assert config.confidence_at_hop(0) == pytest.approx(0.6)
    assert config.confidence_at_hop(1) == pytest.approx(0.3)
    assert config.confidence_at_hop(2) == pytest.approx(0.15)
    # Floored, never below the minimum.
    assert config.confidence_at_hop(20) == pytest.approx(0.05)


def test_every_finding_is_probabilistic_with_reasoning(tmp_path: Path) -> None:
    source = FakeSource("bitcoin", {"s": [_tx("t", [("s", "1")], [("d", "1")])]})
    module = CryptoTraceModule(CryptoTraceConfig(), bitcoin_source=source)
    result = module.analyze(_evidence(tmp_path, "s"), tmp_path)
    assert result.findings
    for finding in result.findings:
        assert finding.output_type == "probabilistic"
        assert finding.confidence is not None
        assert finding.method_description.strip()
        assert finding.limitations.strip()
        assert finding.evidence_id == "EV-C"  # cites the case evidence
    assert "not confirmed evidence" in result.findings[0].summary.lower()


# --- FUNDED relationships carry the txid as evidence_id ---------------------


def test_funded_relationships_carry_txid_as_evidence_id(tmp_path: Path) -> None:
    source = FakeSource("bitcoin", {"s": [_tx("TXID-1", [("s", "2")], [("d", "2")])]})
    module = CryptoTraceModule(CryptoTraceConfig(), bitcoin_source=source)
    result = module.analyze(_evidence(tmp_path, "s"), tmp_path)
    funded = [r for r in result.relationships if r.relationship_type is RelationshipType.FUNDED]
    assert funded
    for rel in funded:
        assert rel.relationship_type is RelationshipType.FUNDED
        assert rel.evidence_id == "TXID-1"  # the txid is the edge's provenance
        assert rel.source.value == "s" and rel.target.value == "d"


def test_amount_lives_on_transaction_entity_not_relationship(tmp_path: Path) -> None:
    # The frozen Relationship contract has no amount field; amount is carried on the
    # Transaction entity (txid, amount, addresses).
    assert "amount" not in Relationship.model_fields
    source = FakeSource("bitcoin", {"s": [_tx("TXID-1", [("s", "2")], [("d", "2")])]})
    module = CryptoTraceModule(CryptoTraceConfig(), bitcoin_source=source)
    result = module.analyze(_evidence(tmp_path, "s"), tmp_path)
    txs = _transactions(result)
    assert txs and all("amount" in e.attributes for e in txs)
    tx = next(e for e in txs if e.value == "TXID-1")
    assert tx.attributes["amount"] == "2"
    assert tx.attributes["output_addresses"] == ["d"]


# --- no exchange/mixer/service labelling -----------------------------------


def test_no_wallet_is_labelled_as_exchange_mixer_or_service(tmp_path: Path) -> None:
    chain = {
        "s": [_tx("t0", [("s", "1")], [("hop", "1")])],
        "hop": [_tx("t1", [("hop", "1")], [("dest", "1")])],
    }
    module = CryptoTraceModule(CryptoTraceConfig(), bitcoin_source=FakeSource("bitcoin", chain))
    result = module.analyze(_evidence(tmp_path, "s"), tmp_path)
    forbidden = {"exchange", "mixer", "service", "tumbler", "cluster", "label", "tag"}
    for wallet in _wallets(result):
        keys = {k.lower() for k in wallet.attributes}
        assert keys.isdisjoint(forbidden), f"wallet carries a classification key: {keys}"
        values = {str(v).lower() for v in wallet.attributes.values()}
        assert values.isdisjoint(forbidden), "wallet carries a classification label as a value"
    # And the limitation text explicitly disclaims service inference.
    assert "does NOT mean that service is a party" in result.findings[0].limitations


# --- direction handling -----------------------------------------------------


def test_backward_trace_orients_edges_toward_the_seed() -> None:
    # seed received funds in a tx whose input was 'src'. A backward trace must yield
    # src --FUNDED--> seed (funds flowed INTO the seed from src).
    chain = {"seed": [_tx("t", [("src", "1")], [("seed", "1")])]}
    engine = _engine(FakeSource("bitcoin", chain))
    result = engine.trace(["seed"], Direction.BACKWARD, max_depth=1)
    assert result.edges
    edge = result.edges[0]
    assert (edge.source, edge.target) == ("src", "seed")
    assert edge.direction is Direction.BACKWARD


def test_both_direction_walks_forward_and_backward() -> None:
    chain = {
        "seed": [
            _tx("out", [("seed", "1")], [("dst", "1")]),  # seed spent -> dst (forward)
            _tx("in", [("origin", "1")], [("seed", "1")]),  # origin -> seed (backward)
        ]
    }
    engine = _engine(FakeSource("bitcoin", chain))
    result = engine.trace(["seed"], Direction.BOTH, max_depth=1)
    pairs = {(e.source, e.target) for e in result.edges}
    assert ("seed", "dst") in pairs
    assert ("origin", "seed") in pairs


def test_change_output_back_to_self_is_not_a_hop() -> None:
    chain = {"s": [_tx("t", [("s", "5")], [("s", "3"), ("d", "2")])]}  # 3 BTC change to self
    engine = _engine(FakeSource("bitcoin", chain))
    result = engine.trace(["s"], Direction.FORWARD, max_depth=1)
    targets = {e.target for e in result.edges}
    assert targets == {"d"}  # the self/change output is not expanded


# --- txid seed --------------------------------------------------------------


def test_txid_seed_expands_to_transaction_counterparties(tmp_path: Path) -> None:
    seed_tx = _tx("SEEDTX", [("i", "2")], [("o1", "1"), ("o2", "1")])
    by_txid = {"SEEDTX": seed_tx}
    by_address = {
        "o1": [_tx("t1", [("o1", "1")], [("x", "1")])],
        "o2": [_tx("t2", [("o2", "1")], [("y", "1")])],
    }
    source = FakeSource("bitcoin", by_address, by_txid=by_txid)
    module = CryptoTraceModule(CryptoTraceConfig(), bitcoin_source=source)
    reference = '{"chain": "bitcoin", "txid": "SEEDTX", "direction": "forward", "max_depth": 2}'
    result = module.analyze(_evidence(tmp_path, reference, evidence_type="txid"), tmp_path)
    values = {w.value for w in _wallets(result)}
    assert {"o1", "o2", "x", "y"} <= values
    # The seed transaction itself is emitted, marked as such.
    seed_entity = next(e for e in _transactions(result) if e.value == "SEEDTX")
    assert seed_entity.attributes["role"] == "seed-transaction"


def test_txid_reference_requires_chain(tmp_path: Path) -> None:
    module = CryptoTraceModule(CryptoTraceConfig(), bitcoin_source=FakeSource("bitcoin", {}))
    with pytest.raises(ReferenceError, match="chain"):
        module.analyze(_evidence(tmp_path, '{"txid": "abc"}'), tmp_path)


# --- reference parsing ------------------------------------------------------


def test_bare_ambiguous_txid_is_rejected(tmp_path: Path) -> None:
    module = CryptoTraceModule(CryptoTraceConfig(), bitcoin_source=FakeSource("bitcoin", {}))
    with pytest.raises(ReferenceError, match="ambiguous txid"):
        module.analyze(_evidence(tmp_path, "a" * 64), tmp_path)


def test_empty_or_missing_reference_raises(tmp_path: Path) -> None:
    module = CryptoTraceModule(CryptoTraceConfig(), bitcoin_source=FakeSource("bitcoin", {}))
    with pytest.raises(ReferenceError, match="empty"):
        module.analyze(_evidence(tmp_path, "   "), tmp_path)
    missing = EvidenceView(
        evidence_id="EV-C",
        sha256="a" * 64,
        copy_path=tmp_path / "nope.txt",
        original_filename="nope.txt",
        evidence_type="crypto",
        size_bytes=0,
    )
    with pytest.raises(ReferenceError, match="missing"):
        module.analyze(missing, tmp_path)


def test_json_reference_with_evm_address_infers_chain(tmp_path: Path) -> None:
    source = FakeSource(
        "ethereum", {_EVM_SEED: [_tx("t", [(_EVM_SEED, "1")], [(_EVM_CP, "1")], chain="ethereum")]}
    )
    module = CryptoTraceModule(CryptoTraceConfig(evm_chain="ethereum"), evm_source=source)
    reference = f'{{"address": "{_EVM_SEED}", "direction": "forward"}}'
    result = module.analyze(_evidence(tmp_path, reference), tmp_path)
    assert any(w.value == _EVM_SEED for w in _wallets(result))


def test_unknown_direction_is_rejected(tmp_path: Path) -> None:
    module = CryptoTraceModule(CryptoTraceConfig(), bitcoin_source=FakeSource("bitcoin", {}))
    with pytest.raises(ReferenceError, match="direction"):
        module.analyze(_evidence(tmp_path, '{"address": "bcX", "direction": "sideways"}'), tmp_path)


def test_json_without_address_or_txid_is_rejected(tmp_path: Path) -> None:
    module = CryptoTraceModule(CryptoTraceConfig(), bitcoin_source=FakeSource("bitcoin", {}))
    with pytest.raises(ReferenceError, match="neither an address nor a txid"):
        module.analyze(_evidence(tmp_path, '{"chain": "bitcoin"}'), tmp_path)


def test_txid_with_no_attributable_addresses_is_rejected(tmp_path: Path) -> None:
    seed_tx = _tx("SEEDTX", [(None, "1")], [(None, "1")])  # coinbase-like, no addresses
    source = FakeSource("bitcoin", {}, by_txid={"SEEDTX": seed_tx})
    module = CryptoTraceModule(CryptoTraceConfig(), bitcoin_source=source)
    with pytest.raises(ReferenceError, match="no attributable addresses"):
        module.analyze(_evidence(tmp_path, '{"chain": "bitcoin", "txid": "SEEDTX"}'), tmp_path)


# --- progress reporting -----------------------------------------------------


def test_progress_is_reported(tmp_path: Path) -> None:
    events: list[tuple[str, int]] = []
    chain = {"s": [_tx("t", [("s", "1")], [("d", "1")])]}
    module = CryptoTraceModule(CryptoTraceConfig(), bitcoin_source=FakeSource("bitcoin", chain))
    module.analyze(_evidence(tmp_path, "s"), tmp_path, progress=lambda m, p: events.append((m, p)))
    assert events and all(0 <= percent <= 100 for _, percent in events)


# --- HTTP client: rate-limit back-off --------------------------------------


def _http_with_opener(open_fn: Any, *, max_retries: int = 3) -> JsonHttpClient:
    client = JsonHttpClient(5.0, RateLimiter(0.0, sleep=lambda _s: None), max_retries=max_retries)
    client._opener.open = open_fn  # type: ignore[method-assign]
    return client


def test_http_client_backs_off_on_429_then_succeeds() -> None:
    state = {"n": 0}

    @contextlib.contextmanager
    def flaky(request: Any, timeout: float) -> Any:
        state["n"] += 1
        if state["n"] == 1:
            raise urllib.error.HTTPError(request.full_url, 429, "Too Many", {}, None)  # type: ignore[arg-type]
        yield io.BytesIO(b'{"ok": true}')

    client = _http_with_opener(flaky)
    assert client.get_json("https://explorer.example/x") == {"ok": True}
    assert state["n"] == 2  # retried once after the 429


def test_http_client_raises_rate_limited_after_retries() -> None:
    @contextlib.contextmanager
    def always_429(request: Any, timeout: float) -> Any:
        raise urllib.error.HTTPError(request.full_url, 429, "Too Many", {}, None)  # type: ignore[arg-type]
        yield  # pragma: no cover

    client = _http_with_opener(always_429, max_retries=2)
    with pytest.raises(RateLimitedError, match="rate limited"):
        client.get_json("https://explorer.example/x")


def test_http_client_wraps_network_errors() -> None:
    @contextlib.contextmanager
    def boom(request: Any, timeout: float) -> Any:
        raise OSError("connection refused")
        yield  # pragma: no cover

    client = _http_with_opener(boom)
    with pytest.raises(DataSourceError, match="connection refused"):
        client.get_json("https://explorer.example/x")


def test_http_client_wraps_non_429_http_errors() -> None:
    @contextlib.contextmanager
    def five_hundred(request: Any, timeout: float) -> Any:
        raise urllib.error.HTTPError(request.full_url, 500, "Server Error", {}, None)  # type: ignore[arg-type]
        yield  # pragma: no cover

    client = _http_with_opener(five_hundred)
    with pytest.raises(DataSourceError, match="HTTP 500"):
        client.get_json("https://explorer.example/x")


# --- backend parsing (real response shapes, mocked transport) --------------


def _gw_tx(txid: str, time: int | None, ins: list[Any], outs: list[Any]) -> dict[str, Any]:
    """One HaskoinTransactionResponse-shaped tx (the authenticated gateway shape)."""
    return {
        "txId": txid,
        "time": time,
        "inputs": [{"address": a, "value": v} for a, v in ins],
        "outputs": [{"address": a, "value": v} for a, v in outs],
    }


def test_blockchain_com_gateway_parses_address_transactions() -> None:
    # One short page (< limit) => a single POST, no second page requested.
    page0 = {
        "transactions": [
            _gw_tx("h1", 1709294400, [("A", 150000000)], [("B", 100000000), ("C", 50000000)])
        ],
        "limit": 50,
        "offset": 0,
    }
    http = FakeHttp([page0])
    source = BlockchainComSource(
        "https://api.blockchain.info/explorer-gateway-kt", http, api_key="k"
    )  # type: ignore[arg-type]
    txs = source.address_transactions("A")
    assert len(txs) == 1
    tx = txs[0]
    assert tx.txid == "h1"
    assert tx.timestamp == datetime.fromtimestamp(1709294400, tz=UTC)
    assert tx.inputs[0].address == "A" and tx.inputs[0].amount == Decimal("1.5")
    assert {o.address for o in tx.outputs} == {"B", "C"}
    # POST to the /btc/address/transactions path, key in the X-Explorer-Auth-Key header
    # (never a query param), offset-paginated body.
    assert http.urls[0].endswith("/btc/address/transactions")
    assert http.headers[0] == {"X-Explorer-Auth-Key": "k"}
    assert http.bodies[0] == {"address": "A", "limit": 50, "offset": 0}
    assert len(http.urls) == 1  # a short page stops pagination


def test_blockchain_com_gateway_follows_pages_until_short_page() -> None:
    full = {"transactions": [_gw_tx(f"t{i}", 1, [("A", 1)], [("B", 1)]) for i in range(50)]}
    tail = {"transactions": [_gw_tx("last", 1, [("A", 1)], [("B", 1)])]}
    http = FakeHttp([full, tail])
    source = BlockchainComSource("https://api.blockchain.info/explorer-gateway-kt", http)  # type: ignore[arg-type]
    txs = source.address_transactions("A")
    assert len(txs) == 51  # 50 (page 0) + 1 (page 1, short => stop)
    assert [b["offset"] for b in http.bodies] == [0, 50]  # offset advanced by the page limit
    assert http.headers[0] == {}  # no key => no auth header sent


def test_blockchain_com_gateway_max_pages_caps_pagination() -> None:
    full = {"transactions": [_gw_tx(f"t{i}", 1, [("A", 1)], [("B", 1)]) for i in range(50)]}
    http = FakeHttp([full, full, full])  # every page full; cap must stop the loop
    source = BlockchainComSource(
        "https://api.blockchain.info/explorer-gateway-kt", http, max_pages=2
    )  # type: ignore[arg-type]
    txs = source.address_transactions("A")
    assert len(txs) == 100  # exactly max_pages (2) pages, not a runaway
    assert len(http.urls) == 2


def test_blockchain_com_gateway_end_of_pages_error_body_stops_not_raises() -> None:
    # Past the last page the gateway returns an {"error": ...} body, not an empty list.
    full = {"transactions": [_gw_tx(f"t{i}", 1, [("A", 1)], [("B", 1)]) for i in range(50)]}
    err = {
        "error": {"code": "BAD_REQUEST", "message": "Haskoin getAddressTransactions returned 404"}
    }
    http = FakeHttp([full, err])
    source = BlockchainComSource("https://api.blockchain.info/explorer-gateway-kt", http)  # type: ignore[arg-type]
    txs = source.address_transactions("A")
    assert len(txs) == 50  # the error page is treated as end-of-pages, not a failure


def test_blockchain_com_gateway_single_tx_shape() -> None:
    tx_payload = _gw_tx("t", None, [], [("Z", 1)])
    http = FakeHttp([tx_payload])
    source = BlockchainComSource(
        "https://api.blockchain.info/explorer-gateway-kt", http, api_key="k"
    )  # type: ignore[arg-type]
    tx = source.transaction("t")
    assert tx.txid == "t" and tx.timestamp is None
    assert tx.outputs[0].address == "Z"
    assert http.urls[0].endswith("/btc/transaction")
    assert http.bodies[0] == {"txId": "t"}
    assert http.headers[0] == {"X-Explorer-Auth-Key": "k"}


def test_blockchain_com_gateway_rejects_bad_shapes() -> None:
    # A first-page error body (no transactions array) is a hard failure, not empty success.
    err = {"error": {"code": "BAD_REQUEST", "message": "bad address"}}
    source = BlockchainComSource("https://api.blockchain.info/explorer-gateway-kt", FakeHttp([err]))  # type: ignore[arg-type]
    with pytest.raises(DataSourceError, match="address-transactions"):
        source.address_transactions("A")
    bad_tx = BlockchainComSource(
        "https://api.blockchain.info/explorer-gateway-kt", FakeHttp([{"nope": 1}])
    )  # type: ignore[arg-type]
    with pytest.raises(DataSourceError, match="transaction"):
        bad_tx.transaction("t")


def test_blockstream_parses_esplora_shapes() -> None:
    esplora = [
        {
            "txid": "e1",
            "status": {"block_time": 1709294400},
            "vin": [{"prevout": {"scriptpubkey_address": "A", "value": 200000000}}],
            "vout": [{"scriptpubkey_address": "B", "value": 200000000}],
        }
    ]
    source = BlockstreamSource("https://blockstream.info/api", FakeHttp([esplora]))  # type: ignore[arg-type]
    txs = source.address_transactions("A")
    assert txs[0].txid == "e1"
    assert txs[0].inputs[0].amount == Decimal("2")
    assert txs[0].outputs[0].address == "B"


def test_blockstream_single_tx_and_bad_shape() -> None:
    tx_payload = {"txid": "e2", "status": {}, "vin": [], "vout": []}
    source = BlockstreamSource("https://blockstream.info/api", FakeHttp([tx_payload]))  # type: ignore[arg-type]
    assert source.transaction("e2").txid == "e2"
    bad = BlockstreamSource("https://blockstream.info/api", FakeHttp([{"not": "a list"}]))  # type: ignore[arg-type]
    with pytest.raises(DataSourceError):
        bad.address_transactions("A")


def _evm_txrow(
    h: str, frm: str, to: str, value_wei: str = "1000000000000000000", ts: str = "1709294400"
) -> dict[str, Any]:
    return {"hash": h, "timeStamp": ts, "from": frm, "to": to, "value": value_wei}


def _evm_page(rows: list[Any]) -> dict[str, Any]:
    return {"status": "1", "result": rows}


_EVM_EMPTY = {"status": "0", "result": []}  # an empty page ends an action's pagination


def test_etherscan_parses_external_internal_and_token() -> None:
    # address_transactions fetches three account actions in order: txlist, txlistinternal,
    # tokentx. Native ETH transfers carry no asset; the ERC-20 transfer carries its asset.
    txlist = _evm_page([_evm_txrow("0xabc", _EVM_SEED, _EVM_CP)])
    internal = _evm_page([_evm_txrow("0xint", _EVM_SEED, _EVM_CP, value_wei="500000000000000000")])
    token = _evm_page(
        [
            {
                "hash": "0xtok",
                "timeStamp": "1709294400",
                "from": _EVM_SEED,
                "to": _EVM_CP,
                "value": "5000000",  # 5 USDC at 6 decimals
                "tokenSymbol": "USDC",
                "tokenDecimal": "6",
                "contractAddress": "0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48",
            }
        ]
    )
    http = FakeHttp([txlist, internal, token])
    source = EtherscanSource("https://api.etherscan.io/v2/api", http, "k", chainid=1)  # type: ignore[arg-type]
    txs = source.address_transactions(_EVM_SEED)
    assert [t.txid for t in txs] == ["0xabc", "0xint", "0xtok"]
    external, internal_tx, tok = txs
    # native ETH legs: asset unlabelled, amount in whole ETH
    assert external.asset is None and external.outputs[0].amount == Decimal("1")
    assert internal_tx.asset is None and internal_tx.outputs[0].amount == Decimal("0.5")
    # token leg: labelled asset, amount scaled by tokenDecimal — never read as 5,000,000 ETH
    assert tok.asset == "USDC" and tok.asset_decimals == 6
    assert tok.outputs[0].amount == Decimal("5")
    assert tok.asset_contract == "0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48"
    # every account call is V2 (chainid) and paginated (page/offset).
    assert [("action=txlist" in u) for u in http.urls][0]
    assert "action=txlistinternal" in http.urls[1] and "action=tokentx" in http.urls[2]
    assert all("chainid=1" in u and "/v2/api" in u for u in http.urls)
    assert "page=1" in http.urls[0] and "offset=1000" in http.urls[0]


def test_etherscan_paginates_until_short_page() -> None:
    # page_size=2: txlist page 1 is full (2 rows) so page 2 is fetched; page 2 is short
    # (1 row) so pagination ends. No records are silently dropped, and no truncation.
    page1 = _evm_page(
        [_evm_txrow("0x1", _EVM_SEED, _EVM_CP), _evm_txrow("0x2", _EVM_SEED, _EVM_CP)]
    )
    page2 = _evm_page([_evm_txrow("0x3", _EVM_SEED, _EVM_CP)])
    http = FakeHttp([page1, page2, _EVM_EMPTY, _EVM_EMPTY])
    source = EtherscanSource("u", http, None, page_size=2)  # type: ignore[arg-type]
    txs = source.address_transactions(_EVM_SEED)
    assert [t.txid for t in txs] == ["0x1", "0x2", "0x3"]  # both pages retrieved
    assert "page=1" in http.urls[0] and "page=2" in http.urls[1]
    assert source.truncation_events == []  # a short page is the natural end, not a cap


def test_etherscan_records_truncation_at_the_page_cap() -> None:
    # page_size=2, max_pages=2: both txlist pages are full, so the cap is hit with more
    # possibly unretrieved -> a truncation event is recorded (never a silent stop).
    full = _evm_page([_evm_txrow("0x1", _EVM_SEED, _EVM_CP), _evm_txrow("0x2", _EVM_SEED, _EVM_CP)])
    http = FakeHttp([full, full, _EVM_EMPTY, _EVM_EMPTY])
    source = EtherscanSource("u", http, None, max_pages=2, page_size=2)  # type: ignore[arg-type]
    txs = source.address_transactions(_EVM_SEED)
    assert len([t for t in txs if t.asset is None]) == 4  # 2 pages x 2 rows were retrieved
    assert len(source.truncation_events) == 1
    event = source.truncation_events[0]
    assert event.address == _EVM_SEED and event.action == "txlist"
    assert event.records_retrieved == 4 and event.page_cap == 2


def test_etherscan_proxy_transaction() -> None:
    proxy = {
        "result": {"hash": "0xdef", "from": _EVM_SEED, "to": _EVM_CP, "value": "0xde0b6b3a7640000"}
    }
    http = FakeHttp([proxy])
    source = EtherscanSource("https://api.etherscan.io/v2/api", http, None, chainid=1)  # type: ignore[arg-type]
    tx = source.transaction("0xdef")
    assert tx.txid == "0xdef" and tx.outputs[0].amount == Decimal("1")
    assert "chainid=1" in http.urls[0]  # V2 contract on the proxy path too


def test_etherscan_rate_limit_and_empty_and_error() -> None:
    throttled = EtherscanSource("u", FakeHttp([{"result": "Max rate limit reached"}]), None)  # type: ignore[arg-type]
    with pytest.raises(RateLimitedError):
        throttled.address_transactions("x")  # fails on the first (txlist) page
    # all three actions empty -> an address with no history, not an error
    empty = EtherscanSource("u", FakeHttp([{"result": "No transactions found"}] * 3), None)  # type: ignore[arg-type]
    assert empty.address_transactions("x") == []
    errored = EtherscanSource("u", FakeHttp([{"result": "Invalid address format"}]), None)  # type: ignore[arg-type]
    with pytest.raises(DataSourceError, match="etherscan error"):
        errored.address_transactions("x")
    malformed = EtherscanSource("u", FakeHttp([{"result": {"not": "a list"}}]), None)  # type: ignore[arg-type]
    with pytest.raises(DataSourceError, match="txlist shape"):
        malformed.address_transactions("x")
    no_tx = EtherscanSource("u", FakeHttp([{"result": None}]), None)  # type: ignore[arg-type]
    with pytest.raises(DataSourceError, match="not found"):
        no_tx.transaction("x")


def test_module_surfaces_etherscan_truncation_as_a_finding(tmp_path: Path) -> None:
    module = CryptoTraceModule(CryptoTraceConfig())
    evidence = _evidence(tmp_path, "x")

    class _Inner:
        truncation_events = [EtherscanTruncation("0xseed", "txlist", 20000, 10)]

    findings = module._truncation_findings(_Inner(), evidence, datetime.now(UTC))
    assert len(findings) == 1
    finding = findings[0]
    assert "0xseed" in finding.summary and "txlist" in finding.summary
    assert "NOT retrieved" in finding.summary and "INCOMPLETE" in finding.summary
    assert finding.output_type == "probabilistic"


def test_evm_rate_interval_enforces_five_calls_per_second() -> None:
    # A global interval faster than 5/s is floored to 0.2s on the Etherscan path;
    # a stricter (slower) global interval is respected.
    fast = CryptoTraceModule(CryptoTraceConfig(min_query_interval_seconds=0.01))
    assert fast._evm_rate_interval() >= 0.2  # <= 5 calls/second
    slow = CryptoTraceModule(CryptoTraceConfig(min_query_interval_seconds=0.5))
    assert slow._evm_rate_interval() == 0.5


# --- conformance, gating, factory ------------------------------------------


def test_supports_gates_on_crypto_reference_type(tmp_path: Path) -> None:
    module = CryptoTraceModule(CryptoTraceConfig(), bitcoin_source=FakeSource("bitcoin", {}))
    assert module.supports(_evidence(tmp_path, "x", evidence_type="crypto")) is True
    assert module.supports(_evidence(tmp_path, "x", evidence_type="wallet-address")) is True
    assert module.supports(_evidence(tmp_path, "x", evidence_type="txid")) is True
    assert module.supports(_evidence(tmp_path, "x", evidence_type="pcap")) is False
    assert module.supports(_evidence(tmp_path, "x", evidence_type="ioc")) is False


def test_module_conformance_and_registration() -> None:
    module = CryptoTraceModule(CryptoTraceConfig(), bitcoin_source=FakeSource("bitcoin", {}))
    assert isinstance(module, ForensicModule)
    assert module.module_id == "analysis.crypto"
    assert module.output_type == "probabilistic"
    registry = ModuleRegistry()
    registry.register(module)
    assert "analysis.crypto" in registry


def test_no_artifacts_are_emitted(tmp_path: Path) -> None:
    source = FakeSource("bitcoin", {"s": [_tx("t", [("s", "1")], [("d", "1")])]})
    module = CryptoTraceModule(CryptoTraceConfig(), bitcoin_source=source)
    result = module.analyze(_evidence(tmp_path, "s"), tmp_path)
    assert result.artifacts == []


def test_build_module_factory(monkeypatch: pytest.MonkeyPatch) -> None:
    for key in ("BLOCKCHAIN_COM_API_KEY", "ETHERSCAN_API_KEY", "CRYPTO_CACHE_DIR"):
        monkeypatch.delenv(key, raising=False)
    module = build_module()
    assert module.module_id == "analysis.crypto"
    assert module.output_type == "probabilistic"


def test_config_from_env(monkeypatch: pytest.MonkeyPatch) -> None:
    for key in ("BLOCKCHAIN_COM_API_KEY", "ETHERSCAN_API_KEY", "CRYPTO_CACHE_DIR"):
        monkeypatch.delenv(key, raising=False)
    monkeypatch.setenv("ETHERSCAN_API_KEY", "etherkey")  # pragma: allowlist secret
    monkeypatch.setenv("CRYPTO_TRACE_MAX_DEPTH", "6")
    monkeypatch.setenv("CRYPTO_CACHE_DIR", "/tmp/qaif-crypto")
    config = CryptoTraceConfig.from_env()
    assert config.etherscan_api_key == "etherkey"  # pragma: allowlist secret
    assert config.absolute_max_depth == 6
    assert config.cache_dir == Path("/tmp/qaif-crypto")  # noqa: S108 (test env value)
    assert config.blockchain_com_api_key is None


# --- celery task ------------------------------------------------------------


def test_celery_task_runs_and_returns_summary(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from modules.analysis.crypto import tasks as tasks_mod

    calls: list[tuple[str, int]] = []

    class FakeModule:
        def __init__(self, config: Any) -> None:
            pass

        def analyze(self, evidence: Any, workdir: Any, progress: Any = None) -> ModuleResult:
            if progress is not None:
                progress("tracing", 50)
                calls.append(("tracing", 50))
            wallet = Entity.model_validate(
                {
                    "entity_type": EntityType.WALLET,
                    "value": "bcX",
                    "first_seen": _TS,
                    "last_seen": _TS,
                    "source_module": "analysis.crypto",
                    "confidence": 0.5,
                }
            )
            return ModuleResult(output_type="probabilistic", entities=[wallet])

    monkeypatch.setattr(tasks_mod, "CryptoTraceModule", FakeModule)
    copy = tmp_path / "ref.txt"
    copy.write_text("bcX", encoding="utf-8")
    outcome = tasks_mod.trace_wallet_task.apply(
        kwargs={
            "evidence_id": "EV",
            "sha256": "a" * 64,
            "copy_path": str(copy),
            "original_filename": "ref.txt",
            "evidence_type": "crypto",
            "size_bytes": 3,
        }
    )
    assert outcome.get() == {"entities": 1, "relationships": 0, "findings": 0, "artifacts": 0}
    assert calls == [("tracing", 50)]  # progress was wired through


# --- integration (real APIs, shallow, deselected by default) ----------------


@pytest.mark.integration
def test_integration_real_bitcoin_shallow() -> None:
    address = os.environ.get("CRYPTO_IT_BTC_ADDRESS")
    if not address:
        pytest.skip("set CRYPTO_IT_BTC_ADDRESS to a PUBLIC reference address to run this")
    module = CryptoTraceModule(CryptoTraceConfig(default_depth=1, absolute_max_depth=1))
    evidence = _wire_reference(address, "crypto")
    try:
        result = module.analyze(evidence, Path(evidence.copy_path).parent)
    except (urllib.error.URLError, OSError, DataSourceError) as exc:
        pytest.skip(f"bitcoin explorer unreachable: {exc}")
    assert _wallets_of(result), "no wallet parsed from a real Blockchain.com/Blockstream response"
    assert all(f.output_type == "probabilistic" for f in result.findings)
    assert result.artifacts == []


@pytest.mark.integration
def test_integration_real_blockchain_com_fallback_keyed() -> None:
    """Exercise the AUTHENTICATED Blockchain.com fallback: a real keyed gateway call.

    Forces the fallback path by giving :class:`FallbackBitcoinSource` a primary that
    always fails, so the real ``explorer-gateway-kt`` backend resolves the hop with
    the ``X-Explorer-Auth-Key`` header — proving the keyed POST+paginated path parses
    a live response (txid, amount, inputs, outputs), not a mock.
    """
    address = os.environ.get("CRYPTO_IT_BTC_ADDRESS")
    key = os.environ.get("BLOCKCHAIN_COM_API_KEY")
    if not (address and key):
        pytest.skip("set CRYPTO_IT_BTC_ADDRESS and BLOCKCHAIN_COM_API_KEY (public values) to run")
    config = CryptoTraceConfig()
    http = JsonHttpClient(config.timeout_seconds, RateLimiter(config.min_query_interval_seconds))
    blockchain_com = BlockchainComSource(
        config.bitcoin_fallback_url, http, key, max_pages=config.bitcoin_fallback_max_pages
    )
    source = FallbackBitcoinSource(_BoomSource(DataSourceError("primary down")), blockchain_com)
    try:
        txs = source.address_transactions(address)
    except (urllib.error.URLError, OSError, DataSourceError) as exc:
        pytest.skip(f"blockchain.com gateway unreachable: {exc}")
    assert txs, "no transaction parsed from a real authenticated Blockchain.com response"
    assert source.fallback_events, "the fallback path was not exercised"
    tx = txs[0]
    assert tx.txid, "real txid parsed"
    assert tx.inputs or tx.outputs, "real inputs/outputs parsed"
    assert any(leg.amount > 0 for leg in (*tx.inputs, *tx.outputs)), "a real amount parsed"


@pytest.mark.integration
def test_integration_real_evm_shallow() -> None:
    address = os.environ.get("CRYPTO_IT_ETH_ADDRESS")
    key = os.environ.get("ETHERSCAN_API_KEY")
    if not (address and key):
        pytest.skip("set CRYPTO_IT_ETH_ADDRESS and ETHERSCAN_API_KEY (public values) to run this")
    module = CryptoTraceModule(
        CryptoTraceConfig.from_env().__class__(
            default_depth=1,
            absolute_max_depth=1,
            etherscan_api_key=key,
            evm_max_pages_per_address=1,  # shallow: a single page keeps this cheap
        )
    )
    evidence = _wire_reference(
        f'{{"chain": "ethereum", "address": "{address}", "direction": "forward"}}', "crypto"
    )
    try:
        result = module.analyze(evidence, Path(evidence.copy_path).parent)
    except (urllib.error.URLError, OSError, DataSourceError) as exc:
        pytest.skip(f"etherscan unreachable: {exc}")
    assert _wallets_of(result), "no wallet parsed from a real Etherscan response"
    assert all(f.output_type == "probabilistic" for f in result.findings)


@pytest.mark.integration
def test_integration_real_evm_pagination_busy_address() -> None:
    """Prove pagination on a >1,000-tx address: either it pulls past one page, or the
    per-address cap fires and is recorded — never a silent single-page truncation.

    Uses page_size=1000 (the real free-tier cap) and max_pages=2, so a busy address both
    exceeds one page (retrieved > 1000) and trips the cap (a truncation is recorded).
    """
    address = os.environ.get("CRYPTO_IT_ETH_ADDRESS")
    key = os.environ.get("ETHERSCAN_API_KEY")
    if not (address and key):
        pytest.skip("set CRYPTO_IT_ETH_ADDRESS and ETHERSCAN_API_KEY (public values) to run this")
    config = CryptoTraceConfig()
    http = JsonHttpClient(config.timeout_seconds, RateLimiter(0.25))  # <= 5 calls/second
    source = EtherscanSource(
        config.evm_url, http, key, chainid=config.evm_chainid, max_pages=2, page_size=1000
    )
    try:
        txs = source.address_transactions(address)
    except (urllib.error.URLError, OSError, DataSourceError) as exc:
        pytest.skip(f"etherscan unreachable: {exc}")
    retrieved = len(txs)
    truncated = bool(source.truncation_events)
    assert retrieved > 1000 or truncated, (
        f"neither paged past 1000 nor recorded a truncation: retrieved={retrieved}"
    )


def _wallets_of(result: ModuleResult) -> list[Entity]:
    return [e for e in result.entities if e.entity_type is EntityType.WALLET]


def _wire_reference(reference: str, evidence_type: str) -> EvidenceView:
    import tempfile

    directory = Path(tempfile.mkdtemp())
    ref = directory / "ref.txt"
    ref.write_text(reference, encoding="utf-8")
    return EvidenceView(
        evidence_id="EV-IT",
        sha256="a" * 64,
        copy_path=ref,
        original_filename="ref.txt",
        evidence_type=evidence_type,
        size_bytes=ref.stat().st_size,
    )
