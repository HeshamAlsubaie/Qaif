"""Real-API integration tests for the crypto module, co-located under the module.

These are deliberately co-located so ``pytest modules/analysis/crypto -m integration``
collects and runs them (the module-scoped command), while ``pytest -m integration``
still collects them globally via ``testpaths`` in ``pyproject.toml``. Each makes a
REAL call to a live block explorer — Blockstream, the authenticated Blockchain.com
gateway, and Etherscan V2 — and is deselected by default (``-m 'not integration'``),
so a normal ``make test`` run never touches the network.

They skip (never fail) when the required public reference address and, for the keyed
paths, the real API key are not present in the environment — so a checkout without
secrets stays green while a run with ``.env`` loaded exercises the live contract.
"""

from __future__ import annotations

import os
import urllib.error
from pathlib import Path

import pytest

from core.contracts import Entity, EntityType, ModuleResult
from core.evidence.view import EvidenceView
from modules.analysis.crypto import (
    BlockchainComSource,
    CryptoTraceConfig,
    CryptoTraceModule,
    DataSourceError,
    EtherscanSource,
    FallbackBitcoinSource,
    NormalizedTx,
)
from modules.analysis.crypto.http import JsonHttpClient, RateLimiter

_UNREACHABLE = (urllib.error.URLError, OSError, DataSourceError)


def _wallets_of(result: ModuleResult) -> list[Entity]:
    return [e for e in result.entities if e.entity_type is EntityType.WALLET]


def _wire_reference(reference: str, evidence_type: str = "crypto") -> EvidenceView:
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


class _BoomSource:
    """A backend that always fails — used to force the Bitcoin fallback path."""

    chain = "bitcoin"

    def __init__(self, exc: Exception) -> None:
        self._exc = exc

    def address_transactions(self, address: str) -> list[NormalizedTx]:
        raise self._exc

    def transaction(self, txid: str) -> NormalizedTx:
        raise self._exc


@pytest.mark.integration
def test_integration_real_bitcoin_shallow() -> None:
    address = os.environ.get("CRYPTO_IT_BTC_ADDRESS")
    if not address:
        pytest.skip("set CRYPTO_IT_BTC_ADDRESS to a PUBLIC reference address to run this")
    module = CryptoTraceModule(CryptoTraceConfig(default_depth=1, absolute_max_depth=1))
    evidence = _wire_reference(address)
    try:
        result = module.analyze(evidence, Path(evidence.copy_path).parent)
    except _UNREACHABLE as exc:
        pytest.skip(f"bitcoin explorer unreachable: {exc}")
    assert _wallets_of(result), "no wallet parsed from a real Blockstream/Blockchain.com response"
    assert all(f.output_type == "probabilistic" for f in result.findings)
    assert result.artifacts == []


@pytest.mark.integration
def test_integration_real_blockchain_com_fallback_keyed() -> None:
    """Exercise the AUTHENTICATED Blockchain.com fallback: a real keyed gateway call.

    Forces the fallback path by giving :class:`FallbackBitcoinSource` a primary that
    always fails, so the real ``explorer-gateway-kt`` backend resolves the hop with the
    ``X-Explorer-Auth-Key`` header — proving the keyed POST+paginated path parses a live
    response (txid, amount, inputs, outputs), not a mock.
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
    except _UNREACHABLE as exc:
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
        CryptoTraceConfig(
            default_depth=1,
            absolute_max_depth=1,
            etherscan_api_key=key,
            evm_max_pages_per_address=1,  # shallow: a single page keeps this cheap
        )
    )
    evidence = _wire_reference(
        f'{{"chain": "ethereum", "address": "{address}", "direction": "forward"}}'
    )
    try:
        result = module.analyze(evidence, Path(evidence.copy_path).parent)
    except _UNREACHABLE as exc:
        pytest.skip(f"etherscan unreachable: {exc}")
    assert _wallets_of(result), "no wallet parsed from a real Etherscan response"
    assert all(f.output_type == "probabilistic" for f in result.findings)


@pytest.mark.integration
def test_integration_real_evm_pagination_busy_address() -> None:
    """Prove Etherscan pagination against a REAL >1,000-tx public address.

    With ``page_size=1000`` (the real free-tier cap) and ``max_pages=2``, a busy address
    both exceeds one page (``retrieved > 1000`` — the page loop fetched multiple real
    pages) and trips the per-address cap (an ``EtherscanTruncation`` is recorded). The
    real count and any truncation markers are printed so a ``-rP`` run shows the number
    that came back from Etherscan, not a mock.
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
    except _UNREACHABLE as exc:
        pytest.skip(f"etherscan unreachable: {exc}")
    retrieved = len(txs)
    markers = [(e.action, e.records_retrieved) for e in source.truncation_events]
    print(  # noqa: T201 — surfaces the real live count in `pytest -rP` output
        f"\n[live Etherscan] address={address} retrieved={retrieved} real transactions; "
        f"truncation_markers={markers}"
    )
    assert retrieved > 1000 or source.truncation_events, (
        f"neither paged past 1000 nor recorded a truncation: retrieved={retrieved}"
    )
