"""The crypto-tracing analysis module — ``analysis.crypto``, probabilistic.

Given a case reference naming a wallet address or a txid (and a chain), this
module runs the in-house :class:`~modules.analysis.crypto.engine.TraversalEngine`
over a public block explorer and returns the funds-flow as canonical entities and
relationships that join the single case graph:

* ``Wallet`` per address reached (normalized via the shared contract's EIP-55 /
  base58 rule, so it correlates with the same wallet seen anywhere else).
* ``Transaction`` per transaction that produced a hop (this is where ``amount``
  lives — the frozen Relationship contract has no amount field).
* ``Wallet --FUNDED--> Wallet`` per hop, citing the txid as ``evidence_id``.

Everything is **probabilistic** (R4): every entity, relationship, and finding
carries a confidence, and each finding lands in the probabilistic tier with a
non-empty ``method_description`` and ``limitations``. The module never labels a
wallet as an exchange, mixer, or service — clustering and entity labelling are
3.2/4.3 concerns. It emits only what the chain proves: address A funded address B
in transaction C.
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
    normalize_value,
    validate_result,
)

from .bitcoin import BlockchainComSource, BlockstreamSource, FallbackBitcoinSource
from .cache import RateLimiter, ResponseCache
from .config import CryptoTraceConfig
from .datasource import CachingWalletSource, NormalizedTx, WalletDataSource
from .engine import Direction, ProgressReporter, TraceResult, TraceTx, TraversalEngine
from .errors import ReferenceError
from .evm import EtherscanSource, EtherscanTruncation
from .http import JsonHttpClient

_MODULE_ID = "analysis.crypto"
_MODULE_VERSION = "1.0.0"
_OUTPUT_TYPE: OutputType = "probabilistic"

# The Etherscan free tier rate-limits at 5 calls/second. The EVM path's rate limiter
# is clamped to at least this interval so the ceiling holds even if the global
# min-interval is configured lower (docs/ENVIRONMENT.md §14).
_ETHERSCAN_MAX_CALLS_PER_SEC = 5
_ETHERSCAN_MIN_INTERVAL_SECONDS = 1.0 / _ETHERSCAN_MAX_CALLS_PER_SEC

# Evidence/reference types this module accepts (a wallet address or txid ref).
_CRYPTO_TYPES = frozenset(
    {
        "crypto",
        "crypto-trace",
        "crypto-reference",
        "wallet",
        "wallet-address",
        "blockchain",
        "transaction-ref",
        "txid",
    }
)

_BITCOIN = "bitcoin"


def _method_description(
    seed: str, chain: str, direction: Direction, depth: int, backend: str
) -> str:
    return (
        f"In-house breadth-first traversal of the {chain} transaction graph from seed "
        f"{seed!r}, following {direction.value} for up to {depth} hops. Each edge asserts only "
        f"that one address appears on one side of a transaction and another address on the "
        f"other side, taken from the block explorer's own transaction data ({backend}). No "
        f"external flow-tracing service is used; no clustering, heuristics, or entity labelling "
        f"is applied — every hop is reproducible from the cited transaction."
    )


_LIMITATIONS = (
    "An address is an identifier, not a person or organisation. A funds-flow edge is not proof "
    "of a controlling relationship: Bitcoin pools all inputs of a transaction, so a link between "
    "a specific input and output address is inferred from co-occurrence in one transaction, not "
    "proven direct payment. A hop through a service address (exchange, mixer, payment processor) "
    "does NOT mean that service is a party to the case — address clustering and service labelling "
    "are out of scope for this module and are not performed. Confidence decays with hop distance "
    "from the seed. Any truncated expansion (recorded separately) means some branches were not "
    "followed."
)


@dataclass(frozen=True)
class TraceRequest:
    """A parsed case reference: what to trace, on which chain, how, how deep."""

    chain: str
    seed_kind: str  # "address" or "txid"
    value: str
    direction: Direction
    max_depth: int | None


class CryptoTraceModule:
    """Multi-hop cryptocurrency funds tracing — probabilistic output (§4)."""

    module_id: str = _MODULE_ID
    module_version: str = _MODULE_VERSION
    output_type: OutputType = _OUTPUT_TYPE

    def __init__(
        self,
        config: CryptoTraceConfig,
        *,
        bitcoin_source: WalletDataSource | None = None,
        evm_source: WalletDataSource | None = None,
    ) -> None:
        self._config = config
        # Injected sources are used verbatim (unit tests). Real backends are built
        # lazily and wrapped in a cache so a re-run makes zero network calls.
        self._bitcoin_source = bitcoin_source
        self._evm_source = evm_source

    def supports(self, evidence: Evidence) -> bool:
        """Gate on the crypto reference evidence type (a wallet address or txid)."""
        return evidence.evidence_type.strip().lower() in _CRYPTO_TYPES

    def analyze(
        self, evidence: Evidence, workdir: Path, progress: ProgressReporter | None = None
    ) -> ModuleResult:
        """Trace the referenced wallet/txid and emit the funds-flow subgraph.

        Reads the case reference from ``evidence.copy_path`` (the verified copy,
        never the original — R1), resolves the seed address(es), walks the graph
        with the bounded in-house engine, and returns probabilistic entities,
        FUNDED relationships, and findings. Emits no artifacts.
        """
        request = self._parse_reference(evidence)
        source = self._source_for(request.chain)
        seeds, seed_tx = self._resolve_seeds(request, source)

        engine = TraversalEngine(
            source,
            normalizer=lambda address: normalize_value(EntityType.WALLET, address),
            breadth_cap=self._config.breadth_cap,
            progress=progress,
        )
        depth = self._config.resolved_depth(request.max_depth)
        trace = engine.trace(seeds, request.direction, depth)

        result = self._to_module_result(trace, seed_tx, request, evidence, source)
        validate_result(self.output_type, result)  # probabilistic => confidence required (R4)
        return result

    # -- reference parsing ---------------------------------------------------

    def _parse_reference(self, evidence: Evidence) -> TraceRequest:
        """Parse the reference file: either a small JSON object or a bare value.

        JSON form: ``{"chain": "bitcoin"|"ethereum"|..., "address"|"txid": "...",
        "direction": "forward"|"backward"|"both", "max_depth": N}``. A bare value is
        treated as an address and its chain inferred from its form (a bare txid is
        ambiguous across chains and requires the JSON form).
        """
        path = evidence.copy_path
        if not path.is_file():
            raise ReferenceError("crypto reference file is missing; expected an address or txid")
        text = path.read_text(encoding="utf-8", errors="replace").strip()
        if not text:
            raise ReferenceError("crypto reference is empty; expected a wallet address or txid")
        try:
            payload = json.loads(text)
        except json.JSONDecodeError:
            return self._infer_from_bare(text)
        if not isinstance(payload, dict):
            return self._infer_from_bare(text)
        return self._request_from_json(payload)

    def _request_from_json(self, payload: dict[str, object]) -> TraceRequest:
        direction = self._parse_direction(payload.get("direction"))
        max_depth = payload.get("max_depth")
        depth = int(max_depth) if isinstance(max_depth, int) else None
        address = payload.get("address")
        txid = payload.get("txid")
        chain_field = payload.get("chain")
        chain = str(chain_field).strip().lower() if isinstance(chain_field, str) else ""
        if isinstance(address, str) and address.strip():
            resolved_chain = chain or self._infer_chain(address.strip())
            return TraceRequest(resolved_chain, "address", address.strip(), direction, depth)
        if isinstance(txid, str) and txid.strip():
            if not chain:
                raise ReferenceError("a txid reference must name its chain (chain is required)")
            return TraceRequest(chain, "txid", txid.strip(), direction, depth)
        raise ReferenceError("crypto reference names neither an address nor a txid")

    def _infer_from_bare(self, text: str) -> TraceRequest:
        first = text.split()[0]
        chain = self._infer_chain(first)
        return TraceRequest(chain, "address", first, Direction.FORWARD, None)

    def _infer_chain(self, value: str) -> str:
        """Infer the chain from an address's form: 0x-hex is EVM, else Bitcoin."""
        body = value[2:] if value[:2].lower() == "0x" else ""
        if value[:2].lower() == "0x" and len(body) == 40:
            return self._config.evm_chain
        if len(value) == 64 and all(c in "0123456789abcdefABCDEF" for c in value):
            raise ReferenceError(
                "a bare 64-hex value is an ambiguous txid; use the JSON form with an explicit chain"
            )
        return _BITCOIN

    @staticmethod
    def _parse_direction(value: object) -> Direction:
        if isinstance(value, str):
            try:
                return Direction(value.strip().lower())
            except ValueError as exc:
                raise ReferenceError(f"unknown direction {value!r}") from exc
        return Direction.FORWARD

    # -- source wiring -------------------------------------------------------

    def _source_for(self, chain: str) -> WalletDataSource:
        """Return the (cached) data source for *chain*, injected or real."""
        if chain == _BITCOIN:
            if self._bitcoin_source is not None:
                return self._bitcoin_source
            return self._build_bitcoin_source()
        if self._evm_source is not None:
            return self._evm_source
        return self._build_evm_source(chain)

    def _build_bitcoin_source(
        self,
    ) -> WalletDataSource:  # pragma: no cover - exercised via integration
        # Blockstream (keyless) is primary: it succeeds on a real call and its
        # multi-hop volume tolerance is verified. The authenticated Blockchain.com
        # gateway (keyed, X-Explorer-Auth-Key header) is the fallback — its rate
        # limits are not numerically documented, so it may not gate a trace
        # (docs/ENVIRONMENT.md §14).
        primary = BlockstreamSource(self._config.bitcoin_primary_url, self._http())
        fallback = BlockchainComSource(
            self._config.bitcoin_fallback_url,
            self._http(),
            self._config.blockchain_com_api_key,
            max_pages=self._config.bitcoin_fallback_max_pages,
        )
        source = FallbackBitcoinSource(primary, fallback)
        return CachingWalletSource(source, self._cache())

    def _evm_rate_interval(self) -> float:
        """Min seconds between Etherscan calls: the 5/s ceiling floors the global interval.

        Enforces ``<= 5 calls/second`` on the Etherscan path specifically — even if the
        global ``min_query_interval_seconds`` is configured faster — while still honouring
        a stricter (slower) global setting.
        """
        return max(self._config.min_query_interval_seconds, _ETHERSCAN_MIN_INTERVAL_SECONDS)

    def _build_evm_source(
        self, chain: str
    ) -> WalletDataSource:  # pragma: no cover - exercised via integration
        source = EtherscanSource(
            self._config.evm_url,
            self._http(min_interval=self._evm_rate_interval()),
            self._config.etherscan_api_key,
            chain=chain,
            chainid=self._config.evm_chainid,
            max_pages=self._config.evm_max_pages_per_address,
        )
        return CachingWalletSource(source, self._cache())

    def _http(self, min_interval: float | None = None) -> JsonHttpClient:  # pragma: no cover
        interval = self._config.min_query_interval_seconds if min_interval is None else min_interval
        return JsonHttpClient(
            self._config.timeout_seconds,
            RateLimiter(interval),
            max_retries=self._config.max_retries,
        )

    def _cache(self) -> ResponseCache:  # pragma: no cover - real backend construction
        directory = self._config.cache_dir or (Path.home() / ".cache" / "qaif-crypto")
        return ResponseCache(directory, self._config.cache_ttl_seconds)

    def _resolve_seeds(
        self, request: TraceRequest, source: WalletDataSource
    ) -> tuple[list[str], NormalizedTx | None]:
        """Resolve the seed address(es) and, for a txid seed, the seed transaction.

        A txid seed is expanded to the transaction's counterparties: its outputs for
        a forward trace (where those funds went next), its inputs for a backward
        trace (where they came from), both for ``both``. Seed breadth is itself
        capped so a fan-out transaction cannot blow past the breadth guard.
        """
        if request.seed_kind == "address":
            return [request.value], None
        tx = source.transaction(request.value)
        addresses: list[str] = []
        if request.direction in (Direction.FORWARD, Direction.BOTH):
            addresses.extend(leg.address for leg in tx.outputs if leg.address is not None)
        if request.direction in (Direction.BACKWARD, Direction.BOTH):
            addresses.extend(leg.address for leg in tx.inputs if leg.address is not None)
        # De-duplicate preserving order, then cap seed breadth.
        seen: set[str] = set()
        unique: list[str] = []
        for address in addresses:
            if address not in seen:
                seen.add(address)
                unique.append(address)
        if not unique:
            raise ReferenceError(
                f"transaction {request.value} has no attributable addresses to seed"
            )
        return unique[: self._config.breadth_cap], tx

    # -- mapping to the case graph -------------------------------------------

    def _to_module_result(
        self,
        trace: TraceResult,
        seed_tx: NormalizedTx | None,
        request: TraceRequest,
        evidence: Evidence,
        source: WalletDataSource,
    ) -> ModuleResult:
        now = datetime.now(UTC)
        wallets = self._build_wallets(trace, now)
        entities: list[Entity] = list(wallets.values())
        entities.extend(self._build_transactions(trace, now))
        if seed_tx is not None:
            entities.append(self._transaction_entity(seed_tx, hop=0, when=now))

        relationships = self._build_relationships(trace, wallets, now)
        findings = self._build_findings(trace, request, evidence, source, now)
        # No artifacts: the trace derives no stored files; provenance lives on the
        # entities and in the cited transactions.
        return ModuleResult(
            output_type=self.output_type,
            entities=entities,
            relationships=relationships,
            findings=findings,
        )

    def _build_wallets(self, trace: TraceResult, now: datetime) -> dict[str, Entity]:
        wallets: dict[str, Entity] = {}
        for node in trace.nodes:
            key = normalize_value(EntityType.WALLET, node.address)
            when = node.timestamp or now
            wallets[key] = Entity.model_validate(
                {
                    "entity_type": EntityType.WALLET,
                    "value": node.address,
                    "first_seen": when,
                    "last_seen": when,
                    "source_module": self.module_id,
                    "confidence": self._config.confidence_at_hop(node.hop),
                    "attributes": {
                        "chain": trace.chain,
                        "distance_hops": node.hop,
                        # Deliberately NO exchange/mixer/service label: this module
                        # emits only chain-proven flow, not entity classification.
                    },
                }
            )
        return wallets

    def _build_transactions(self, trace: TraceResult, now: datetime) -> list[Entity]:
        return [self._transaction_entity_from_trace(tx, now) for tx in trace.transactions]

    def _transaction_entity_from_trace(self, tx: TraceTx, now: datetime) -> Entity:
        when = tx.timestamp or now
        return Entity.model_validate(
            {
                "entity_type": EntityType.TRANSACTION,
                "value": tx.txid,
                "first_seen": when,
                "last_seen": when,
                "source_module": self.module_id,
                "confidence": self._config.confidence_at_hop(tx.hop),
                "attributes": {
                    "chain": tx.chain,
                    "amount": str(tx.total_amount),
                    "input_addresses": list(tx.input_addresses),
                    "output_addresses": list(tx.output_addresses),
                    "distance_hops": tx.hop,
                    **self._asset_attributes(tx.asset, tx.asset_contract, tx.asset_decimals),
                },
            }
        )

    @staticmethod
    def _asset_attributes(
        asset: str | None, contract: str | None, decimals: int | None
    ) -> dict[str, object]:
        """Asset labelling for a Transaction entity: empty for native coin, named for a token.

        A ``None`` asset is the chain's native coin (BTC/ETH) — the amount needs no label.
        A token carries ``asset``/``token_contract``/``token_decimals`` so its amount is
        never read as a native-coin amount of the same magnitude.
        """
        if asset is None:
            return {}
        return {"asset": asset, "token_contract": contract, "token_decimals": decimals}

    def _transaction_entity(self, tx: NormalizedTx, hop: int, when: datetime) -> Entity:
        timestamp = tx.timestamp or when
        return Entity.model_validate(
            {
                "entity_type": EntityType.TRANSACTION,
                "value": tx.txid,
                "first_seen": timestamp,
                "last_seen": timestamp,
                "source_module": self.module_id,
                "confidence": self._config.confidence_at_hop(hop),
                "attributes": {
                    "chain": tx.chain,
                    "amount": str(tx.total_output()),
                    "input_addresses": [leg.address for leg in tx.inputs if leg.address],
                    "output_addresses": [leg.address for leg in tx.outputs if leg.address],
                    "distance_hops": hop,
                    "role": "seed-transaction",
                    **self._asset_attributes(tx.asset, tx.asset_contract, tx.asset_decimals),
                },
            }
        )

    def _build_relationships(
        self, trace: TraceResult, wallets: dict[str, Entity], now: datetime
    ) -> list[Relationship]:
        relationships: list[Relationship] = []
        for edge in trace.edges:
            source_entity = wallets[normalize_value(EntityType.WALLET, edge.source)]
            target_entity = wallets[normalize_value(EntityType.WALLET, edge.target)]
            relationships.append(
                Relationship.model_validate(
                    {
                        "source": source_entity,
                        "target": target_entity,
                        "relationship_type": RelationshipType.FUNDED,
                        "timestamp": edge.timestamp or now,
                        "source_module": self.module_id,
                        # The txid is the relationship's provenance (amount lives on
                        # the Transaction entity — the contract has no amount field).
                        "evidence_id": edge.txid,
                        "confidence": self._config.confidence_at_hop(edge.hop),
                    }
                )
            )
        return relationships

    def _build_findings(
        self,
        trace: TraceResult,
        request: TraceRequest,
        evidence: Evidence,
        source: WalletDataSource,
        now: datetime,
    ) -> list[Finding]:
        backend = type(getattr(source, "_inner", source)).__name__
        seed_label = ", ".join(trace.seeds)
        findings: list[Finding] = [
            self._finding(
                summary=(
                    f"Traced {trace.chain} funds {request.direction.value} from {seed_label!r} to "
                    f"depth {trace.max_depth}: {len(trace.nodes)} address(es), {len(trace.edges)} "
                    f"funding hop(s) across {len(trace.transactions)} transaction(s). This is a "
                    f"probabilistic funds-flow reconstruction — an indicator, not confirmed "
                    f"evidence, and not a determination that any address belongs to a person or "
                    f"service."
                ),
                evidence=evidence,
                when=now,
                confidence=self._config.base_confidence,
                method=_method_description(
                    seed_label, trace.chain, request.direction, trace.max_depth, backend
                ),
            )
        ]
        for truncation in trace.truncations:
            findings.append(
                self._finding(
                    summary=(
                        f"Breadth truncation at {truncation.address} (hop {truncation.hop}, "
                        f"{truncation.direction.value}): {truncation.counterparties_seen} "
                        f"counterparties existed but only "
                        f"{truncation.counterparties_expanded} were expanded. Some branches were "
                        f"NOT followed — this trace is not exhaustive at that node. "
                        f"Not confirmed evidence."
                    ),
                    evidence=evidence,
                    when=now,
                    confidence=self._config.confidence_at_hop(truncation.hop),
                    method=_method_description(
                        truncation.address,
                        trace.chain,
                        truncation.direction,
                        trace.max_depth,
                        backend,
                    ),
                )
            )
        events = getattr(source, "_inner", None)
        fallback_events = getattr(events, "fallback_events", None)
        if fallback_events:
            findings.append(
                self._finding(
                    summary=(
                        f"The primary Bitcoin backend was unavailable for "
                        f"{len(fallback_events)} lookup(s); the keyless fallback backend was used "
                        f"instead. Data provenance for those hops is the fallback source. "
                        f"Not confirmed evidence."
                    ),
                    evidence=evidence,
                    when=now,
                    confidence=self._config.base_confidence,
                    method="Backend failover recorded by FallbackBitcoinSource during traversal.",
                )
            )
        findings.extend(self._truncation_findings(events, evidence, now))
        return findings

    def _truncation_findings(
        self, events: object, evidence: Evidence, now: datetime
    ) -> list[Finding]:
        """Surface per-address Etherscan page-cap truncations — capped history is never silent.

        Same discipline as the engine's breadth truncation and the mixer/IOC suppression
        logs: the investigator MUST see that an address's history was capped and that
        transactions beyond the cap were not retrieved.
        """
        truncation_events = getattr(events, "truncation_events", None)
        if not truncation_events:
            return []
        findings: list[Finding] = []
        for event in truncation_events:
            if not isinstance(event, EtherscanTruncation):
                continue
            findings.append(
                self._finding(
                    summary=(
                        f"Etherscan history for {event.address} was capped on '{event.action}' at "
                        f"the per-address page limit: {event.records_retrieved} record(s) were "
                        f"retrieved across {event.page_cap} page(s) and transactions beyond that "
                        f"cap were NOT retrieved. This address's history is INCOMPLETE and the "
                        f"trace is not exhaustive here. Not confirmed evidence."
                    ),
                    evidence=evidence,
                    when=now,
                    confidence=self._config.base_confidence,
                    method=(
                        f"Per-address pagination cap ({event.page_cap} pages) reached in "
                        f"EtherscanSource for action '{event.action}'; raise "
                        f"evm_max_pages_per_address to retrieve more."
                    ),
                )
            )
        return findings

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


def build_module() -> CryptoTraceModule:
    """Zero-argument factory for registry discovery (entry point ``qaif.modules``)."""
    return CryptoTraceModule(CryptoTraceConfig.from_env())
