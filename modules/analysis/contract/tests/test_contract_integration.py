"""Real-API integration tests for the contract module, co-located under the module.

These are deliberately co-located so ``pytest modules/analysis/contract -m integration``
collects and runs them (the module-scoped command), while ``pytest -m integration``
still collects them globally via ``testpaths`` in ``pyproject.toml``. Each makes REAL
calls to the live Etherscan V2 API and is deselected by default (``-m 'not integration'``),
so a normal ``make test`` run never touches the network.

They skip (never fail) when ``ETHERSCAN_API_KEY`` is absent from the environment — so a
checkout without secrets stays green while a run with ``.env`` loaded exercises the live
contract. The reference addresses default to well-known PUBLIC mainnet contracts/EOAs
(public knowledge, not secrets — R7) and are overridable via the environment.
"""

from __future__ import annotations

import os
import urllib.error
from pathlib import Path

import pytest

from core.contracts import EntityType, RelationshipType
from core.evidence.view import EvidenceView
from modules.analysis.contract import ContractAnalysisConfig, ContractAnalysisModule
from modules.analysis.crypto.errors import DataSourceError

_UNREACHABLE = (urllib.error.URLError, OSError, DataSourceError)

# Well-known PUBLIC Ethereum mainnet reference addresses (public knowledge, not secrets).
# Overridable via the environment for a different fixture.
_VERIFIED = os.environ.get(
    "CONTRACT_IT_VERIFIED_ADDRESS",
    "0x6B175474E89094C44Da98b954EedeAC495271d0F",  # DAI (verified)
)
_EOA = os.environ.get(
    "CONTRACT_IT_EOA_ADDRESS",
    "0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045",  # vitalik.eth (EOA)
)
_PROXY = os.environ.get(
    "CONTRACT_IT_PROXY_ADDRESS",
    "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48",  # USDC (proxy)
)


def _module(tmp_path: Path, key: str) -> ContractAnalysisModule:
    config = ContractAnalysisConfig(etherscan_api_key=key, cache_dir=tmp_path / "cache")
    return ContractAnalysisModule(config)


def _wire_reference(tmp_path: Path, address: str) -> EvidenceView:
    ref = tmp_path / "ref.txt"
    ref.write_text(f'{{"chain": "ethereum", "address": "{address}"}}', encoding="utf-8")
    return EvidenceView(
        evidence_id="EV-IT-CT",
        sha256="a" * 64,
        copy_path=ref,
        original_filename="ref.txt",
        evidence_type="contract",
        size_bytes=ref.stat().st_size,
    )


def _require_key() -> str:
    key = os.environ.get("ETHERSCAN_API_KEY")
    if not key:
        pytest.skip("set ETHERSCAN_API_KEY (a free public key) to run the real Etherscan V2 tests")
    return key


@pytest.mark.integration
def test_integration_real_verified_contract(tmp_path: Path) -> None:
    """A real VERIFIED public contract: is_contract=true and its source is retrieved."""
    key = _require_key()
    module = _module(tmp_path, key)
    evidence = _wire_reference(tmp_path, _VERIFIED)
    try:
        result = module.analyze(evidence, tmp_path)
    except _UNREACHABLE as exc:
        pytest.skip(f"etherscan unreachable: {exc}")
    contract = next(
        e
        for e in result.entities
        if e.entity_type is EntityType.WALLET and e.normalized_value.lower() == _VERIFIED.lower()
    )
    assert contract.attributes["is_contract"] is True
    assert contract.attributes["verified"] is True, "a well-known token should be verified"
    print(  # noqa: T201 — surfaces the live characterization in `pytest -rP`
        f"\n[live Etherscan] verified={_VERIFIED} name={contract.attributes.get('contract_name')} "
        f"compiler={contract.attributes.get('compiler_version')}"
    )
    assert all(f.output_type == "probabilistic" for f in result.findings)
    assert result.artifacts == []


@pytest.mark.integration
def test_integration_real_eoa(tmp_path: Path) -> None:
    """A real known EOA: eth_getCode is empty, so is_contract=false and no relationships."""
    key = _require_key()
    module = _module(tmp_path, key)
    evidence = _wire_reference(tmp_path, _EOA)
    try:
        result = module.analyze(evidence, tmp_path)
    except _UNREACHABLE as exc:
        pytest.skip(f"etherscan unreachable: {exc}")
    wallets = [e for e in result.entities if e.entity_type is EntityType.WALLET]
    assert len(wallets) == 1 and wallets[0].attributes["is_contract"] is False
    assert not result.relationships
    print(f"\n[live Etherscan] eoa={_EOA} is_contract=False (empty bytecode)")  # noqa: T201


@pytest.mark.integration
def test_integration_real_proxy_contract(tmp_path: Path) -> None:
    """A real known proxy: a PROXIES link to its implementation is emitted."""
    key = _require_key()
    module = _module(tmp_path, key)
    evidence = _wire_reference(tmp_path, _PROXY)
    try:
        result = module.analyze(evidence, tmp_path)
    except _UNREACHABLE as exc:
        pytest.skip(f"etherscan unreachable: {exc}")
    proxies = [r for r in result.relationships if r.relationship_type is RelationshipType.PROXIES]
    assert proxies, "a known proxy must yield a PROXIES relationship to its implementation"
    edge = proxies[0]
    assert edge.target.value, "the implementation address was resolved"
    print(  # noqa: T201
        f"\n[live Etherscan] proxy={_PROXY} PROXIES-> implementation={edge.target.value}"
    )
