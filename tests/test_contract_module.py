"""Tests for the contract-characterization module (modules.analysis.contract).

The Etherscan backend is mocked for unit tests: a fake data source returns the
three characterization results (bytecode, source metadata, creation record), so the
entity/relationship mapping, the caching, and the reference parsing are all exercised
without a live explorer. Every claim the task makes has a test that proves it:

* an empty eth_getCode ('0x') => is_contract=false (EOA); non-empty => is_contract=true;
* NO ``SmartContract`` entity is ever created (it is a Wallet + is_contract, per §15);
* a verified contract sets contract_name/compiler attributes;
* an unverified contract records a limitation and never infers behavior;
* getcontractcreation yields a deployer Wallet + DEPLOYED with the creation txHash
  as evidence_id;
* a proxy yields an implementation Wallet + PROXIES;
* a probabilistic entity without confidence is rejected by the contract;
* a re-run hits cache and makes zero network calls;
* the backend query paths (eth_getCode / getsourcecode / getcontractcreation) parse
  real Etherscan V2 response shapes with the 5-calls/second ceiling respected.

Integration tests (``@pytest.mark.integration``) hit the real Etherscan V2 API and are
co-located under ``modules/analysis/contract/tests``; they are deselected by default.
"""

from __future__ import annotations

from datetime import UTC, datetime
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
from core.evidence.view import EvidenceView
from modules.analysis.contract import (
    ContractAnalysisConfig,
    ContractAnalysisModule,
    ContractReferenceError,
    build_module,
)
from modules.analysis.contract.source import CachingContractSource
from modules.analysis.crypto.cache import ResponseCache
from modules.analysis.crypto.errors import DataSourceError, RateLimitedError
from modules.analysis.crypto.evm import (
    EtherscanSource,
    EvmContractCode,
    EvmContractCreation,
    EvmContractSource,
)

# Synthetic (non-real) EVM addresses. The EIP-55 expectation is COMPUTED from the
# shared contract, never hardcoded, so the test proves delegation to core/contracts.
_ADDR = "0x" + "ab" * 20  # pragma: allowlist secret
_DEPLOYER = "0x" + "11" * 20  # pragma: allowlist secret
_IMPL = "0x" + "cd" * 20  # pragma: allowlist secret
_CREATE_TX = "0x" + "ee" * 32
_BYTECODE = "0x60806040523480156100"


class FakeContractSource:
    """An in-memory ContractDataSource that counts calls (for the cache test)."""

    def __init__(
        self,
        chain: str,
        code: EvmContractCode,
        source: EvmContractSource | None = None,
        creation: EvmContractCreation | None = None,
    ) -> None:
        self.chain = chain
        self._code = code
        self._source = source
        self._creation = creation
        self.code_calls = 0
        self.source_calls = 0
        self.creation_calls = 0

    def contract_code(self, address: str) -> EvmContractCode:
        self.code_calls += 1
        return self._code

    def contract_source(self, address: str) -> EvmContractSource:
        self.source_calls += 1
        assert self._source is not None
        return self._source

    def contract_creation(self, address: str) -> EvmContractCreation | None:
        self.creation_calls += 1
        return self._creation


class FakeHttp:
    """A JsonHttpClient stand-in returning queued payloads and recording URLs."""

    def __init__(self, payloads: list[Any]) -> None:
        self._payloads = list(payloads)
        self.urls: list[str] = []

    def get_json(self, url: str) -> Any:
        self.urls.append(url)
        return self._payloads.pop(0)


def _evidence(tmp_path: Path, reference: str, *, evidence_type: str = "contract") -> EvidenceView:
    ref = tmp_path / "ref.txt"
    ref.write_text(reference, encoding="utf-8")
    return EvidenceView(
        evidence_id="EV-CT",
        sha256="a" * 64,
        copy_path=ref,
        original_filename="ref.txt",
        evidence_type=evidence_type,
        size_bytes=ref.stat().st_size,
    )


def _wallets(result: ModuleResult) -> list[Entity]:
    return [e for e in result.entities if e.entity_type is EntityType.WALLET]


def _code(bytecode: str = _BYTECODE) -> EvmContractCode:
    return EvmContractCode(address=_ADDR, bytecode=bytecode)


def _source(
    *,
    verified: bool = True,
    name: str = "MyToken",
    compiler: str = "v0.8.19+commit.7dd6d404",
    proxy: bool = False,
    implementation: str | None = None,
) -> EvmContractSource:
    return EvmContractSource(
        address=_ADDR,
        contract_name=name if verified else "",
        compiler_version=compiler if verified else "",
        is_verified=verified,
        is_proxy=proxy,
        implementation=implementation,
    )


def _creation() -> EvmContractCreation:
    return EvmContractCreation(address=_ADDR, deployer=_DEPLOYER, creation_txhash=_CREATE_TX)


def _module(source: FakeContractSource, **cfg: Any) -> ContractAnalysisModule:
    return ContractAnalysisModule(ContractAnalysisConfig(**cfg), source=source)


# --- is_contract determination ---------------------------------------------


def test_empty_bytecode_is_an_eoa_not_a_contract(tmp_path: Path) -> None:
    source = FakeContractSource("ethereum", _code("0x"))
    module = _module(source)
    result = module.analyze(_evidence(tmp_path, _ADDR), tmp_path)
    wallets = _wallets(result)
    assert len(wallets) == 1
    assert wallets[0].attributes["is_contract"] is False
    # An EOA has no source/deployer: those endpoints are not even queried.
    assert source.source_calls == 0 and source.creation_calls == 0
    assert any("externally-owned account" in f.summary.lower() for f in result.findings)
    assert not result.relationships  # no DEPLOYED / PROXIES for an EOA


def test_nonempty_bytecode_is_a_contract_and_no_smartcontract_entity(tmp_path: Path) -> None:
    source = FakeContractSource("ethereum", _code(), _source(), _creation())
    module = _module(source)
    result = module.analyze(_evidence(tmp_path, _ADDR), tmp_path)
    contract = next(w for w in _wallets(result) if w.value == _ADDR)
    assert contract.attributes["is_contract"] is True
    # The §15 decision: a contract is a Wallet + is_contract, NEVER a new entity type.
    assert all(e.entity_type is EntityType.WALLET for e in result.entities)
    assert not hasattr(EntityType, "SMART_CONTRACT")
    assert "SmartContract" not in {t.value for t in EntityType}


def test_is_contract_true_is_not_a_malice_claim(tmp_path: Path) -> None:
    source = FakeContractSource("ethereum", _code(), _source(), _creation())
    module = _module(source)
    result = module.analyze(_evidence(tmp_path, _ADDR), tmp_path)
    # The limitation text must explicitly disclaim a malice inference from bytecode.
    assert all(
        "not a determination that the contract is malicious" in f.limitations.lower()
        for f in result.findings
    )


# --- verified vs unverified source -----------------------------------------


def test_verified_source_sets_name_and_compiler_attributes(tmp_path: Path) -> None:
    source = FakeContractSource("ethereum", _code(), _source(verified=True), _creation())
    module = _module(source)
    result = module.analyze(_evidence(tmp_path, _ADDR), tmp_path)
    contract = next(w for w in _wallets(result) if w.value == _ADDR)
    assert contract.attributes["verified"] is True
    assert contract.attributes["contract_name"] == "MyToken"
    assert contract.attributes["compiler_version"] == "v0.8.19+commit.7dd6d404"


def test_unverified_source_records_limitation_and_infers_nothing(tmp_path: Path) -> None:
    source = FakeContractSource("ethereum", _code(), _source(verified=False), _creation())
    module = _module(source)
    result = module.analyze(_evidence(tmp_path, _ADDR), tmp_path)
    contract = next(w for w in _wallets(result) if w.value == _ADDR)
    assert contract.attributes["verified"] is False
    # No name/compiler is asserted for an unverified contract (behavior not inferred).
    assert "contract_name" not in contract.attributes
    assert "compiler_version" not in contract.attributes
    unverified = [f for f in result.findings if "not verified" in f.summary.lower()]
    assert unverified, "an unverified contract must record a visible limitation finding"
    assert "behavior is unknown" in unverified[0].summary.lower()
    assert unverified[0].output_type == "probabilistic"


# --- deployer / creation provenance ----------------------------------------


def test_creation_yields_deployer_wallet_and_deployed_edge_with_txhash(tmp_path: Path) -> None:
    source = FakeContractSource("ethereum", _code(), _source(), _creation())
    module = _module(source)
    result = module.analyze(_evidence(tmp_path, _ADDR), tmp_path)
    deployed = [r for r in result.relationships if r.relationship_type is RelationshipType.DEPLOYED]
    assert len(deployed) == 1
    edge = deployed[0]
    # deployer --DEPLOYED--> contract, creation txHash is the edge's provenance.
    assert edge.source.value == _DEPLOYER
    assert edge.target.value == _ADDR
    assert edge.evidence_id == _CREATE_TX
    assert edge.confidence is not None
    assert any(w.value == _DEPLOYER for w in _wallets(result))


def test_missing_creation_is_surfaced_not_fabricated(tmp_path: Path) -> None:
    source = FakeContractSource("ethereum", _code(), _source(), creation=None)
    module = _module(source)
    result = module.analyze(_evidence(tmp_path, _ADDR), tmp_path)
    assert not any(r.relationship_type is RelationshipType.DEPLOYED for r in result.relationships)
    assert any("could not be determined" in f.summary.lower() for f in result.findings)


# --- proxy characterization -------------------------------------------------


def test_proxy_yields_implementation_wallet_and_proxies_edge(tmp_path: Path) -> None:
    source = FakeContractSource(
        "ethereum", _code(), _source(proxy=True, implementation=_IMPL), _creation()
    )
    module = _module(source)
    result = module.analyze(_evidence(tmp_path, _ADDR), tmp_path)
    proxies = [r for r in result.relationships if r.relationship_type is RelationshipType.PROXIES]
    assert len(proxies) == 1
    edge = proxies[0]
    assert edge.source.value == _ADDR  # proxy --PROXIES--> implementation
    assert edge.target.value == _IMPL
    assert any(w.value == _IMPL for w in _wallets(result))
    # The link is time-of-observation, scored below a directly-observed fact.
    assert edge.confidence is not None
    contract = next(w for w in _wallets(result) if w.value == _ADDR)
    assert contract.attributes["is_proxy"] is True
    proxy_finding = next(f for f in result.findings if "time-of-observation" in f.summary.lower())
    assert _IMPL in proxy_finding.summary


def test_proxy_with_unresolvable_implementation_is_surfaced(tmp_path: Path) -> None:
    source = FakeContractSource(
        "ethereum", _code(), _source(proxy=True, implementation=None), _creation()
    )
    module = _module(source)
    result = module.analyze(_evidence(tmp_path, _ADDR), tmp_path)
    assert not any(r.relationship_type is RelationshipType.PROXIES for r in result.relationships)
    assert any("could not be resolved" in f.summary.lower() for f in result.findings)


def test_proxy_confidence_is_below_base_confidence(tmp_path: Path) -> None:
    source = FakeContractSource(
        "ethereum", _code(), _source(proxy=True, implementation=_IMPL), _creation()
    )
    module = _module(source, base_confidence=0.9, proxy_confidence=0.5)
    result = module.analyze(_evidence(tmp_path, _ADDR), tmp_path)
    proxies = next(
        r for r in result.relationships if r.relationship_type is RelationshipType.PROXIES
    )
    deployed = next(
        r for r in result.relationships if r.relationship_type is RelationshipType.DEPLOYED
    )
    assert proxies.confidence == pytest.approx(0.5)
    assert deployed.confidence == pytest.approx(0.9)


# --- probabilistic output (R4) ---------------------------------------------


def test_everything_carries_confidence(tmp_path: Path) -> None:
    source = FakeContractSource(
        "ethereum", _code(), _source(proxy=True, implementation=_IMPL), _creation()
    )
    module = _module(source)
    result = module.analyze(_evidence(tmp_path, _ADDR), tmp_path)
    assert result.entities and result.relationships
    assert all(e.confidence is not None for e in result.entities)
    assert all(r.confidence is not None for r in result.relationships)
    validate_result("probabilistic", result)  # passes


def test_probabilistic_entity_without_confidence_rejected_by_contract() -> None:
    now = datetime(2024, 1, 1, tzinfo=UTC)
    entity = Entity.model_validate(
        {
            "entity_type": EntityType.WALLET,
            "value": _ADDR,
            "first_seen": now,
            "last_seen": now,
            "source_module": "analysis.contract",
        }
    )
    assert entity.confidence is None
    with pytest.raises(ValueError, match="confidence"):
        validate_result(
            "probabilistic", ModuleResult(output_type="probabilistic", entities=[entity])
        )


def test_every_finding_is_probabilistic_with_reasoning(tmp_path: Path) -> None:
    source = FakeContractSource("ethereum", _code(), _source(), _creation())
    module = _module(source)
    result = module.analyze(_evidence(tmp_path, _ADDR), tmp_path)
    assert result.findings
    for finding in result.findings:
        assert finding.output_type == "probabilistic"
        assert finding.confidence is not None
        assert finding.method_description.strip()
        assert finding.limitations.strip()
        assert finding.evidence_id == "EV-CT"  # cites the case evidence
    assert "not confirmed evidence" in result.findings[0].summary.lower()


def test_no_artifacts_are_emitted(tmp_path: Path) -> None:
    source = FakeContractSource("ethereum", _code(), _source(), _creation())
    result = _module(source).analyze(_evidence(tmp_path, _ADDR), tmp_path)
    assert result.artifacts == []


# --- normalization delegates to the shared contract (EIP-55) ----------------


def test_wallet_normalization_delegates_to_contract_eip55(tmp_path: Path) -> None:
    source = FakeContractSource("ethereum", _code(), _source(), _creation())
    result = _module(source).analyze(_evidence(tmp_path, _ADDR), tmp_path)
    contract = next(w for w in _wallets(result) if w.value == _ADDR)
    assert contract.normalized_value == normalize_value(EntityType.WALLET, _ADDR)
    assert contract.normalized_value != _ADDR  # checksum applied, not verbatim


# --- caching: a re-run makes zero network calls ----------------------------


def test_rerun_hits_cache_and_makes_zero_network_calls(tmp_path: Path) -> None:
    inner = FakeContractSource(
        "ethereum", _code(), _source(proxy=True, implementation=_IMPL), _creation()
    )
    cached = CachingContractSource(inner, ResponseCache(tmp_path / "cache", ttl_seconds=3600))

    cached.contract_code(_ADDR)
    cached.contract_source(_ADDR)
    cached.contract_creation(_ADDR)
    assert (inner.code_calls, inner.source_calls, inner.creation_calls) == (1, 1, 1)

    cached.contract_code(_ADDR)
    cached.contract_source(_ADDR)
    cached.contract_creation(_ADDR)
    # The re-run added ZERO backend calls — all three served from cache.
    assert (inner.code_calls, inner.source_calls, inner.creation_calls) == (1, 1, 1)


def test_caching_source_caches_absent_creation(tmp_path: Path) -> None:
    inner = FakeContractSource("ethereum", _code(), _source(), creation=None)
    cached = CachingContractSource(inner, ResponseCache(tmp_path / "cache", ttl_seconds=3600))
    assert cached.contract_creation(_ADDR) is None
    assert cached.contract_creation(_ADDR) is None  # served from cache
    assert inner.creation_calls == 1  # a "no creation" answer is not re-queried


# --- Etherscan V2 backend parsing (real response shapes, mocked transport) --


def _etherscan(payloads: list[Any]) -> EtherscanSource:
    return EtherscanSource("https://api.etherscan.io/v2/api", FakeHttp(payloads), "k", chainid=1)  # type: ignore[arg-type]


def test_etherscan_contract_code_eoa_and_contract() -> None:
    eoa = _etherscan([{"jsonrpc": "2.0", "id": 1, "result": "0x"}])
    code = eoa.contract_code(_ADDR)
    assert code.is_contract is False
    contract = _etherscan([{"jsonrpc": "2.0", "id": 1, "result": _BYTECODE}])
    code2 = contract.contract_code(_ADDR)
    assert code2.is_contract is True and code2.bytecode == _BYTECODE
    # V2 contract on the proxy path: chainid + eth_getCode.
    assert "chainid=1" in contract._http.urls[0]  # type: ignore[attr-defined]
    assert "action=eth_getCode" in contract._http.urls[0]  # type: ignore[attr-defined]


def test_etherscan_contract_code_missing_result_raises() -> None:
    source = _etherscan([{"jsonrpc": "2.0", "id": 1}])
    with pytest.raises(DataSourceError, match="no bytecode"):
        source.contract_code(_ADDR)


def test_etherscan_getsourcecode_verified_unverified_proxy() -> None:
    verified = _etherscan(
        [
            {
                "status": "1",
                "result": [
                    {
                        "SourceCode": "contract X {}",
                        "ABI": '[{"type":"function"}]',
                        "ContractName": "MyToken",
                        "CompilerVersion": "v0.8.19",
                        "Proxy": "0",
                        "Implementation": "",
                    }
                ],
            }
        ]
    )
    src = verified.contract_source(_ADDR)
    assert src.is_verified is True and src.contract_name == "MyToken"
    assert src.compiler_version == "v0.8.19" and src.is_proxy is False

    unverified = _etherscan(
        [
            {
                "status": "1",
                "result": [
                    {
                        "SourceCode": "",
                        "ABI": "Contract source code not verified",
                        "ContractName": "",
                        "CompilerVersion": "",
                        "Proxy": "0",
                        "Implementation": "",
                    }
                ],
            }
        ]
    )
    assert unverified.contract_source(_ADDR).is_verified is False

    proxy = _etherscan(
        [
            {
                "status": "1",
                "result": [
                    {
                        "ABI": '[{"type":"function"}]',
                        "ContractName": "Proxy",
                        "CompilerVersion": "v0.8.19",
                        "Proxy": "1",
                        "Implementation": _IMPL,
                    }
                ],
            }
        ]
    )
    psrc = proxy.contract_source(_ADDR)
    assert psrc.is_proxy is True and psrc.implementation == _IMPL


def test_etherscan_getsourcecode_error_and_bad_shape() -> None:
    errored = _etherscan([{"status": "0", "result": "Invalid Address format"}])
    with pytest.raises(DataSourceError, match="getsourcecode error"):
        errored.contract_source(_ADDR)
    throttled = _etherscan([{"result": "Max rate limit reached"}])
    with pytest.raises(RateLimitedError):
        throttled.contract_source(_ADDR)
    bad = _etherscan([{"status": "1", "result": []}])
    with pytest.raises(DataSourceError, match="unexpected getsourcecode shape"):
        bad.contract_source(_ADDR)


def test_etherscan_getcontractcreation_and_empty() -> None:
    present = _etherscan(
        [
            {
                "status": "1",
                "result": [
                    {
                        "contractAddress": _ADDR,
                        "contractCreator": _DEPLOYER,
                        "txHash": _CREATE_TX,
                    }
                ],
            }
        ]
    )
    creation = present.contract_creation(_ADDR)
    assert creation is not None
    assert creation.deployer == _DEPLOYER and creation.creation_txhash == _CREATE_TX

    empty = _etherscan([{"status": "0", "message": "No data found", "result": "No data found"}])
    assert empty.contract_creation(_ADDR) is None
    empty_list = _etherscan([{"status": "1", "result": []}])
    assert empty_list.contract_creation(_ADDR) is None


def test_etherscan_getcontractcreation_error_and_throttle() -> None:
    throttled = _etherscan([{"result": "Max rate limit reached"}])
    with pytest.raises(RateLimitedError):
        throttled.contract_creation(_ADDR)
    errored = _etherscan([{"status": "0", "result": "Invalid Address format"}])
    with pytest.raises(DataSourceError, match="getcontractcreation error"):
        errored.contract_creation(_ADDR)


def test_evm_rate_interval_enforces_five_calls_per_second() -> None:
    fast = ContractAnalysisConfig(min_query_interval_seconds=0.01)
    assert fast.evm_rate_interval() >= 0.2  # <= 5 calls/second
    slow = ContractAnalysisConfig(min_query_interval_seconds=0.5)
    assert slow.evm_rate_interval() == 0.5


# --- reference parsing / gating / conformance ------------------------------


def test_json_reference_with_explicit_chain(tmp_path: Path) -> None:
    source = FakeContractSource("ethereum", _code(), _source(), _creation())
    module = _module(source)
    reference = f'{{"chain": "ethereum", "address": "{_ADDR}"}}'
    result = module.analyze(_evidence(tmp_path, reference), tmp_path)
    assert any(w.value == _ADDR for w in _wallets(result))


def test_bare_address_reference(tmp_path: Path) -> None:
    source = FakeContractSource("ethereum", _code(), _source(), _creation())
    result = _module(source).analyze(_evidence(tmp_path, f"  {_ADDR}  "), tmp_path)
    assert any(w.value == _ADDR for w in _wallets(result))


def test_non_evm_address_is_rejected(tmp_path: Path) -> None:
    module = _module(FakeContractSource("ethereum", _code()))
    with pytest.raises(ContractReferenceError, match="EVM contract address"):
        # A public example Bitcoin (non-EVM) address, rejected by the EVM gate.
        btc = "1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN2"  # pragma: allowlist secret
        module.analyze(_evidence(tmp_path, btc), tmp_path)


def test_empty_or_missing_reference_raises(tmp_path: Path) -> None:
    module = _module(FakeContractSource("ethereum", _code()))
    with pytest.raises(ContractReferenceError, match="empty"):
        module.analyze(_evidence(tmp_path, "   "), tmp_path)
    missing = EvidenceView(
        evidence_id="EV-CT",
        sha256="a" * 64,
        copy_path=tmp_path / "nope.txt",
        original_filename="nope.txt",
        evidence_type="contract",
        size_bytes=0,
    )
    with pytest.raises(ContractReferenceError, match="missing"):
        module.analyze(missing, tmp_path)


def test_json_without_address_is_rejected(tmp_path: Path) -> None:
    module = _module(FakeContractSource("ethereum", _code()))
    with pytest.raises(ContractReferenceError, match="no address"):
        module.analyze(_evidence(tmp_path, '{"chain": "ethereum"}'), tmp_path)


def test_config_rejects_incoherent_confidence() -> None:
    with pytest.raises(ValueError, match="within"):
        ContractAnalysisConfig(base_confidence=1.5)
    with pytest.raises(ValueError, match="must not exceed"):
        ContractAnalysisConfig(base_confidence=0.5, proxy_confidence=0.9)


def test_supports_gates_on_contract_reference_type(tmp_path: Path) -> None:
    module = _module(FakeContractSource("ethereum", _code()))
    assert module.supports(_evidence(tmp_path, "x", evidence_type="contract")) is True
    assert module.supports(_evidence(tmp_path, "x", evidence_type="contract-address")) is True
    assert module.supports(_evidence(tmp_path, "x", evidence_type="evm-contract")) is True
    assert module.supports(_evidence(tmp_path, "x", evidence_type="pcap")) is False
    assert module.supports(_evidence(tmp_path, "x", evidence_type="crypto")) is False


def test_module_conformance_and_registration() -> None:
    module = _module(FakeContractSource("ethereum", _code()))
    assert isinstance(module, ForensicModule)
    assert module.module_id == "analysis.contract"
    assert module.output_type == "probabilistic"
    registry = ModuleRegistry()
    registry.register(module)
    assert "analysis.contract" in registry


def test_build_module_factory(monkeypatch: pytest.MonkeyPatch) -> None:
    for key in ("ETHERSCAN_API_KEY", "CONTRACT_CACHE_DIR", "CRYPTO_CACHE_DIR"):
        monkeypatch.delenv(key, raising=False)
    module = build_module()
    assert module.module_id == "analysis.contract"
    assert module.output_type == "probabilistic"


def test_config_from_env(monkeypatch: pytest.MonkeyPatch) -> None:
    for key in ("ETHERSCAN_API_KEY", "CONTRACT_CACHE_DIR", "CRYPTO_CACHE_DIR"):
        monkeypatch.delenv(key, raising=False)
    monkeypatch.setenv("ETHERSCAN_API_KEY", "etherkey")  # pragma: allowlist secret
    monkeypatch.setenv("CONTRACT_PROXY_CONFIDENCE", "0.6")
    config = ContractAnalysisConfig.from_env()
    assert config.etherscan_api_key == "etherkey"  # pragma: allowlist secret
    assert config.proxy_confidence == pytest.approx(0.6)
