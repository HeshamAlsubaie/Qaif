"""The contract-characterization analysis module — ``analysis.contract``, probabilistic.

Given a case reference naming an EVM contract address, this module CHARACTERIZES
that address and its provenance against the Etherscan V2 backend (reused verbatim
from the crypto module — same auth, same 5/s rate ceiling, same cache) and returns
canonical entities/relationships that join the single case graph:

* The address as a ``Wallet`` with ``is_contract`` (per the §15 decision — a contract
  address is an on-chain address, so it is a Wallet with an attribute, NOT a new
  ``SmartContract`` entity type). ``contract_name``/``compiler_version`` are added only
  when the source is verified.
* The deployer as a ``Wallet`` and a ``DEPLOYED`` relationship (deployer -> contract),
  citing the creation transaction hash as ``evidence_id``.
* For a proxy, the implementation as a separate ``Wallet`` and a ``PROXIES``
  relationship (proxy -> implementation) — surfacing the address a proxy hides its
  real logic behind.

**Deliberately narrow scope.** This module characterizes a contract and its
provenance. It does NOT decompile bytecode, do vulnerability analysis, or simulate
execution — those would be a second product and are out of scope.

Everything is **probabilistic** (R4): every entity, relationship, and finding carries
a confidence, and each finding lands in the probabilistic tier with a non-empty
``method_description`` and ``limitations``. The module never infers behavior: an
unverified contract's behavior is stated as unknown; ``is_contract=true`` means
bytecode exists, not that the contract is malicious; a proxy's implementation link is
time-of-observation. Anything that could not be determined is a visible finding, never
a silent omission.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from core.contracts import (
    Entity,
    EntityType,
    Evidence,
    Finding,
    ModuleResult,
    OutputType,
    Relationship,
    RelationshipType,
    validate_result,
)
from modules.analysis.crypto.cache import RateLimiter, ResponseCache
from modules.analysis.crypto.evm import (
    EtherscanSource,
    EvmContractCode,
    EvmContractCreation,
    EvmContractSource,
)
from modules.analysis.crypto.http import JsonHttpClient

from .config import ContractAnalysisConfig
from .errors import ContractReferenceError
from .source import CachingContractSource, ContractDataSource

_MODULE_ID = "analysis.contract"
_MODULE_VERSION = "1.0.0"
_OUTPUT_TYPE: OutputType = "probabilistic"

# Evidence/reference types this module accepts (a contract / EVM-address reference).
_CONTRACT_TYPES = frozenset(
    {
        "contract",
        "contract-address",
        "contract-ref",
        "contract-reference",
        "smart-contract",
        "smartcontract",
        "evm-contract",
        "evm-address",
    }
)

_HEX_DIGITS = frozenset("0123456789abcdefABCDEF")

# The single limitations statement carried by every finding (R4). The conditional
# facts (unverified, unresolved proxy, missing creation) additionally get their own
# dedicated findings so an omission is always visible, never inferred away.
_LIMITATIONS = (
    "This is a probabilistic characterization derived from a third-party block explorer, "
    "not confirmed evidence. is_contract=true means deployed bytecode EXISTS at the address "
    "— it is NOT a determination that the contract is malicious, novel, or reachable. This "
    "module does not decompile bytecode, perform vulnerability analysis, or simulate "
    "execution. An unverified contract's source is not published, so its behavior is UNKNOWN "
    "and is never inferred here. A proxy's implementation link is time-of-observation: the "
    "implementation address can be changed after this observation, so a PROXIES edge reflects "
    "only the contract state at analysis time. An address is an identifier, not a person or "
    "organisation."
)


@dataclass(frozen=True)
class ContractRequest:
    """A parsed case reference: which EVM address to characterize, on which chain."""

    chain: str
    address: str


class ContractAnalysisModule:
    """Contract characterization and provenance — probabilistic output (§4)."""

    module_id: str = _MODULE_ID
    module_version: str = _MODULE_VERSION
    output_type: OutputType = _OUTPUT_TYPE

    def __init__(
        self,
        config: ContractAnalysisConfig,
        *,
        source: ContractDataSource | None = None,
    ) -> None:
        self._config = config
        # An injected source is used verbatim (unit tests). The real backend is built
        # lazily and wrapped in a cache so a re-run makes zero network calls.
        self._source = source

    def supports(self, evidence: Evidence) -> bool:
        """Gate on the contract/EVM-address reference evidence type."""
        return evidence.evidence_type.strip().lower() in _CONTRACT_TYPES

    def analyze(self, evidence: Evidence, workdir: Path) -> ModuleResult:
        """Characterize the referenced contract and emit its provenance subgraph.

        Reads the case reference from ``evidence.copy_path`` (the verified copy, never
        the original — R1), determines is_contract from ``eth_getCode``, and — only for
        a contract — retrieves source/ABI metadata and the deployer/creation record.
        Returns probabilistic entities, DEPLOYED/PROXIES relationships, and findings.
        Emits no artifacts. Never touches ``workdir`` beyond the contract of the API.
        """
        request = self._parse_reference(evidence)
        source = self._source_for(request.chain)

        code = source.contract_code(request.address)
        if not code.is_contract:
            # An EOA: bytecode is empty. Emit the Wallet with is_contract=false and a
            # finding; do NOT fabricate source/deployer for an address that has none.
            return self._eoa_result(request, evidence)

        contract_source = source.contract_source(request.address)
        creation = source.contract_creation(request.address)
        result = self._to_module_result(request, code, contract_source, creation, evidence)
        validate_result(self.output_type, result)  # probabilistic => confidence required (R4)
        return result

    # -- reference parsing ---------------------------------------------------

    def _parse_reference(self, evidence: Evidence) -> ContractRequest:
        """Parse the reference file: a small JSON object or a bare ``0x`` address.

        JSON form: ``{"chain": "ethereum", "address": "0x..."}``. A bare value is
        treated as the contract address; the chain defaults to the configured EVM
        chain label. The address must be a ``0x``-prefixed 40-hex EVM address — a
        non-EVM address is rejected (this module characterizes EVM contracts only).
        """
        path = evidence.copy_path
        if not path.is_file():
            raise ContractReferenceError(
                "contract reference file is missing; expected an EVM contract address"
            )
        text = path.read_text(encoding="utf-8", errors="replace").strip()
        if not text:
            raise ContractReferenceError(
                "contract reference is empty; expected an EVM contract address"
            )
        try:
            payload = json.loads(text)
        except json.JSONDecodeError:
            return self._request_from_bare(text)
        if not isinstance(payload, dict):
            return self._request_from_bare(text)
        return self._request_from_json(payload)

    def _request_from_json(self, payload: dict[str, object]) -> ContractRequest:
        address = payload.get("address")
        chain_field = payload.get("chain")
        chain = str(chain_field).strip().lower() if isinstance(chain_field, str) else ""
        if not (isinstance(address, str) and address.strip()):
            raise ContractReferenceError("contract reference names no address")
        return self._build_request(address.strip(), chain)

    def _request_from_bare(self, text: str) -> ContractRequest:
        return self._build_request(text.split()[0], "")

    def _build_request(self, address: str, chain: str) -> ContractRequest:
        if not self._is_evm_address(address):
            raise ContractReferenceError(
                f"{address!r} is not an EVM contract address (expected 0x + 40 hex); "
                f"this module characterizes EVM contracts only"
            )
        return ContractRequest(chain=chain or self._config.evm_chain, address=address)

    @staticmethod
    def _is_evm_address(value: str) -> bool:
        """True iff *value* is a ``0x``-prefixed 40-hex-character EVM address."""
        if value[:2].lower() != "0x":
            return False
        body = value[2:]
        return len(body) == 40 and all(ch in _HEX_DIGITS for ch in body)

    # -- source wiring -------------------------------------------------------

    def _source_for(self, chain: str) -> ContractDataSource:
        """Return the (cached) data source, injected or the real Etherscan backend."""
        if self._source is not None:
            return self._source
        return self._build_source(chain)

    def _build_source(self, chain: str) -> ContractDataSource:  # pragma: no cover - real backend
        http = JsonHttpClient(
            self._config.timeout_seconds,
            RateLimiter(self._config.evm_rate_interval()),  # <= 5 calls/second (Etherscan)
            max_retries=self._config.max_retries,
        )
        backend = EtherscanSource(
            self._config.evm_url,
            http,
            self._config.etherscan_api_key,
            chain=chain,
            chainid=self._config.evm_chainid,
        )
        directory = self._config.cache_dir or (Path.home() / ".cache" / "qaif-contract")
        return CachingContractSource(
            backend, ResponseCache(directory, self._config.cache_ttl_seconds)
        )

    # -- mapping to the case graph -------------------------------------------

    def _eoa_result(self, request: ContractRequest, evidence: Evidence) -> ModuleResult:
        """The address holds no bytecode — an EOA. Emit the Wallet + a visible finding."""
        now = datetime.now(UTC)
        wallet = self._wallet(
            request.address,
            self._config.base_confidence,
            now,
            {"chain": request.chain, "is_contract": False},
        )
        finding = self._finding(
            summary=(
                f"{request.address} on {request.chain} holds NO deployed bytecode: it is an "
                f"externally-owned account (EOA), not a contract. No source, ABI, or deployer "
                f"is applicable. Not confirmed evidence."
            ),
            evidence=evidence,
            when=now,
            confidence=self._config.base_confidence,
            method=(
                "Etherscan V2 module=proxy&action=eth_getCode returned empty bytecode ('0x') "
                "for the address; an empty code program is the definition of an EOA."
            ),
        )
        result = ModuleResult(output_type=self.output_type, entities=[wallet], findings=[finding])
        validate_result(self.output_type, result)
        return result

    def _to_module_result(
        self,
        request: ContractRequest,
        code: EvmContractCode,
        source: EvmContractSource,
        creation: EvmContractCreation | None,
        evidence: Evidence,
    ) -> ModuleResult:
        now = datetime.now(UTC)
        contract_wallet = self._contract_wallet(request, source, now)
        entities: list[Entity] = [contract_wallet]
        relationships: list[Relationship] = []
        findings: list[Finding] = [
            self._characterization_finding(request, source, creation, evidence, now)
        ]

        # Deployer + DEPLOYED, citing the creation txHash as evidence_id (on-chain provenance).
        if creation is not None:
            deployer_wallet = self._wallet(
                creation.deployer,
                self._config.base_confidence,
                now,
                {"chain": request.chain, "role": "deployer"},
            )
            entities.append(deployer_wallet)
            relationships.append(
                self._relationship(
                    deployer_wallet,
                    contract_wallet,
                    RelationshipType.DEPLOYED,
                    self._config.base_confidence,
                    creation.creation_txhash,
                    now,
                )
            )
        else:
            findings.append(self._missing_creation_finding(request, evidence, now))

        # Unverified source: state the limitation, never infer behavior.
        if not source.is_verified:
            findings.append(self._unverified_finding(request, evidence, now))

        # Proxy: surface the implementation the proxy hides its logic behind.
        if source.is_proxy:
            if source.implementation is not None:
                impl_wallet = self._wallet(
                    source.implementation,
                    self._config.proxy_confidence,
                    now,
                    {"chain": request.chain, "role": "implementation"},
                )
                entities.append(impl_wallet)
                relationships.append(
                    self._relationship(
                        contract_wallet,
                        impl_wallet,
                        RelationshipType.PROXIES,
                        self._config.proxy_confidence,
                        # No transaction underlies a proxy link; the provenance is the
                        # getsourcecode observation on the case evidence at analysis time.
                        evidence.evidence_id,
                        now,
                    )
                )
                findings.append(self._proxy_finding(request, source.implementation, evidence, now))
            else:
                findings.append(self._unresolved_proxy_finding(request, evidence, now))

        return ModuleResult(
            output_type=self.output_type,
            entities=entities,
            relationships=relationships,
            findings=findings,
        )

    def _contract_wallet(
        self, request: ContractRequest, source: EvmContractSource, now: datetime
    ) -> Entity:
        attributes: dict[str, object] = {
            "chain": request.chain,
            "is_contract": True,
            "verified": source.is_verified,
            "is_proxy": source.is_proxy,
        }
        # Name/compiler are meaningful only when the source is verified; for an
        # unverified contract they are empty and are deliberately not asserted.
        if source.is_verified:
            if source.contract_name:
                attributes["contract_name"] = source.contract_name
            if source.compiler_version:
                attributes["compiler_version"] = source.compiler_version
        return self._wallet(request.address, self._config.base_confidence, now, attributes)

    def _wallet(
        self, address: str, confidence: float, when: datetime, attributes: dict[str, object]
    ) -> Entity:
        return Entity.model_validate(
            {
                "entity_type": EntityType.WALLET,
                "value": address,
                "first_seen": when,
                "last_seen": when,
                "source_module": self.module_id,
                "confidence": confidence,
                "attributes": attributes,
            }
        )

    def _relationship(
        self,
        source_entity: Entity,
        target_entity: Entity,
        rel_type: RelationshipType,
        confidence: float,
        evidence_id: str,
        when: datetime,
    ) -> Relationship:
        return Relationship.model_validate(
            {
                "source": source_entity,
                "target": target_entity,
                "relationship_type": rel_type,
                "timestamp": when,
                "source_module": self.module_id,
                "evidence_id": evidence_id,
                "confidence": confidence,
            }
        )

    # -- findings ------------------------------------------------------------

    def _characterization_finding(
        self,
        request: ContractRequest,
        source: EvmContractSource,
        creation: EvmContractCreation | None,
        evidence: Evidence,
        now: datetime,
    ) -> Finding:
        verified = "verified" if source.is_verified else "UNVERIFIED"
        name = f" ({source.contract_name})" if source.is_verified and source.contract_name else ""
        proxy = " It is a proxy contract." if source.is_proxy else ""
        deployer = (
            f" Deployed by {creation.deployer} in tx {creation.creation_txhash}."
            if creation is not None
            else " Its deployer/creation could not be determined."
        )
        return self._finding(
            summary=(
                f"{request.address} on {request.chain} is a contract{name}: deployed bytecode "
                f"exists and its source is {verified}.{proxy}{deployer} This is a probabilistic "
                f"characterization — an indicator, not confirmed evidence, and not a "
                f"determination that the contract is malicious."
            ),
            evidence=evidence,
            when=now,
            confidence=self._config.base_confidence,
            method=(
                "Etherscan V2 characterization: module=proxy&action=eth_getCode (is_contract), "
                "module=contract&action=getsourcecode (source/ABI/proxy), and "
                "module=contract&action=getcontractcreation (deployer/creation tx). No bytecode "
                "decompilation, vulnerability analysis, or execution simulation is performed."
            ),
        )

    def _unverified_finding(
        self, request: ContractRequest, evidence: Evidence, now: datetime
    ) -> Finding:
        return self._finding(
            summary=(
                f"The source code of {request.address} is NOT verified on the explorer: its "
                f"behavior is UNKNOWN and is not inferred here. Only that deployed bytecode "
                f"exists can be asserted. Not confirmed evidence."
            ),
            evidence=evidence,
            when=now,
            confidence=self._config.base_confidence,
            method=(
                "Etherscan getsourcecode returned the unverified sentinel "
                "('Contract source code not verified') for the ABI field."
            ),
        )

    def _proxy_finding(
        self, request: ContractRequest, implementation: str, evidence: Evidence, now: datetime
    ) -> Finding:
        return self._finding(
            summary=(
                f"{request.address} is a PROXY: its real logic is delegated to implementation "
                f"contract {implementation}. This link is time-of-observation — a proxy's "
                f"implementation can be changed later. Not confirmed evidence."
            ),
            evidence=evidence,
            when=now,
            confidence=self._config.proxy_confidence,
            method=(
                "Etherscan getsourcecode reported Proxy=='1' with an Implementation address; a "
                "PROXIES edge to that implementation Wallet is emitted at proxy confidence."
            ),
        )

    def _unresolved_proxy_finding(
        self, request: ContractRequest, evidence: Evidence, now: datetime
    ) -> Finding:
        return self._finding(
            summary=(
                f"{request.address} is a PROXY but its implementation address could NOT be "
                f"resolved from the explorer: the address it delegates logic to is not visible "
                f"here. This is a gap in the characterization, not an absence of a proxy target. "
                f"Not confirmed evidence."
            ),
            evidence=evidence,
            when=now,
            confidence=self._config.proxy_confidence,
            method=(
                "Etherscan getsourcecode reported Proxy=='1' but the Implementation field was "
                "empty; no PROXIES edge is emitted rather than guessing a target."
            ),
        )

    def _missing_creation_finding(
        self, request: ContractRequest, evidence: Evidence, now: datetime
    ) -> Finding:
        return self._finding(
            summary=(
                f"The deployer and creation transaction of {request.address} could NOT be "
                f"determined: the explorer returned no creation record. The contract's origin "
                f"is unestablished here — no deployer is asserted. Not confirmed evidence."
            ),
            evidence=evidence,
            when=now,
            confidence=self._config.base_confidence,
            method=(
                "Etherscan getcontractcreation returned no creation record for the address; "
                "no DEPLOYED edge is emitted rather than fabricating a deployer."
            ),
        )

    def _finding(
        self, *, summary: str, evidence: Evidence, when: datetime, confidence: float, method: str
    ) -> Finding:
        return Finding.model_validate(
            {
                "summary": summary,
                "timestamp": when,
                "evidence_id": evidence.evidence_id,
                "module_id": self.module_id,
                "output_type": "probabilistic",
                "confidence": confidence,
                "method_description": method,
                "limitations": _LIMITATIONS,
            }
        )


def build_module() -> ContractAnalysisModule:
    """Zero-argument factory for registry discovery (entry point ``qaif.modules``)."""
    return ContractAnalysisModule(ContractAnalysisConfig.from_env())
