"""Configuration for the crypto-tracing module: caps, endpoints, and keys.

Two hard-cap ideas live here (a deep, unbounded trace on a busy address is a
self-inflicted DoS on the data source and on us):

* ``default_depth`` / ``absolute_max_depth`` — the requested traversal depth is
  clamped to ``absolute_max_depth`` and can never be exceeded, whatever a caller
  asks for (see :meth:`CryptoTraceConfig.resolved_depth`).
* ``breadth_cap`` — the number of counterparties expanded at a single node/hop.
  When it bites, the engine records a truncation marker (never a silent drop).

Endpoints are named public defaults (mirroring the darkweb module's
``DEFAULT_FEED_BASE_URL`` precedent) and are overridable from the environment, so
a self-hosted node can be swapped in without a code change. API keys come *only*
from the environment (R7); their names live in ``.env.example`` with empty values
and never appear in source. The keyless Blockstream fallback needs no key at all.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

# Public default endpoints (overridable via env). Not secrets — base URLs of
# public block explorers; the darkweb module sets the same precedent with its
# DEFAULT_FEED_BASE_URL constant.
# Blockstream Esplora is the PRIMARY: keyless and verified working on a real call
# (see docs/ENVIRONMENT.md §14). The authenticated Blockchain.com Explorer Gateway
# is the FALLBACK: it works with a keyed header call, but its rate limits are not
# numerically documented, so it is not trusted to gate a multi-hop trace — forensic
# reliability follows what makes a successful verified call, not what carries a key.
DEFAULT_BITCOIN_PRIMARY_URL = "https://blockstream.info/api"
DEFAULT_BITCOIN_FALLBACK_URL = "https://api.blockchain.info/explorer-gateway-kt"
# Etherscan V2 (V1 is deprecated; a current free key requires V2 with an explicit
# chainid — see docs/ENVIRONMENT.md §14). chainid 1 = Ethereum mainnet.
DEFAULT_EVM_URL = "https://api.etherscan.io/v2/api"
DEFAULT_EVM_CHAINID = 1


@dataclass(frozen=True)
class CryptoTraceConfig:
    """Runtime configuration for the crypto-tracing engine and backends.

    * ``default_depth`` — hops to traverse when the reference does not specify one.
    * ``absolute_max_depth`` — the enforced ceiling; a request beyond it is clamped.
    * ``breadth_cap`` — max counterparties expanded at one node/hop; excess is
      recorded as a truncation, not dropped silently.
    * ``base_confidence`` / ``hop_decay`` / ``min_confidence`` — every emitted item
      is probabilistic (R4). Confidence starts at ``base_confidence`` and decays by
      ``hop_decay`` per hop (funds further from the seed are a weaker link), floored
      at ``min_confidence``.
    * ``cache_dir`` / ``cache_ttl_seconds`` — a re-run must not re-query (caching is
      mandatory); ``None`` selects a per-user default directory.
    * ``min_query_interval_seconds`` / ``max_retries`` — throttle real calls and
      back off on HTTP 429.
    * ``*_url`` — swappable backend endpoints.
    * ``bitcoin_fallback_max_pages`` — cap on offset-paginated pages the Blockchain.com
      fallback fetches per address, so a high-volume address cannot trigger a
      self-inflicted DoS (the engine's ``breadth_cap`` trims expansion regardless).
    * ``evm_max_pages_per_address`` — cap on Etherscan ``page``/``offset`` pages fetched
      per address *per account action* (``txlist``/``txlistinternal``/``tokentx``).
      Reaching it with a full final page records a truncation (never a silent drop);
      at the free-tier 1,000 records/page the default 10 covers 10,000 records/action.
    * ``blockchain_com_api_key`` / ``etherscan_api_key`` — from env only (R7).
    """

    default_depth: int = 5
    absolute_max_depth: int = 8
    breadth_cap: int = 25
    base_confidence: float = 0.6
    hop_decay: float = 0.85
    min_confidence: float = 0.05
    timeout_seconds: float = 30.0
    min_query_interval_seconds: float = 0.25
    max_retries: int = 3
    cache_dir: Path | None = None
    cache_ttl_seconds: int = 86_400
    bitcoin_primary_url: str = DEFAULT_BITCOIN_PRIMARY_URL
    bitcoin_fallback_url: str = DEFAULT_BITCOIN_FALLBACK_URL
    bitcoin_fallback_max_pages: int = 10
    evm_url: str = DEFAULT_EVM_URL
    evm_chain: str = "ethereum"
    evm_chainid: int = DEFAULT_EVM_CHAINID
    evm_max_pages_per_address: int = 10
    blockchain_com_api_key: str | None = None
    etherscan_api_key: str | None = None

    def __post_init__(self) -> None:
        """Reject a nonsensical cap configuration loudly at construction."""
        if self.absolute_max_depth < 1:
            raise ValueError("absolute_max_depth must be >= 1")
        if self.default_depth < 1:
            raise ValueError("default_depth must be >= 1")
        if self.default_depth > self.absolute_max_depth:
            raise ValueError("default_depth must not exceed absolute_max_depth")
        if self.breadth_cap < 1:
            raise ValueError("breadth_cap must be >= 1")

    def resolved_depth(self, requested: int | None) -> int:
        """Clamp *requested* into ``[1, absolute_max_depth]`` (the enforced cap).

        ``None`` selects :attr:`default_depth`. A request above the absolute max is
        clamped down — the traversal can never be talked into going deeper than the
        ceiling, which is the whole point of the cap. A request below 1 is raised to
        1. This is the single place the depth ceiling is enforced.
        """
        depth = self.default_depth if requested is None else requested
        if depth < 1:
            return 1
        return min(depth, self.absolute_max_depth)

    def confidence_at_hop(self, hop: int) -> float:
        """Confidence for an item discovered *hop* hops from the seed (R4).

        ``base_confidence`` at the seed (hop 0), decaying by ``hop_decay`` each hop
        and floored at ``min_confidence`` — a funds-flow link three hops out is
        weaker evidence than one hop out, and the score says so. Always within
        ``[min_confidence, base_confidence]`` ⊆ ``[0, 1]``.
        """
        value = self.base_confidence * (self.hop_decay ** max(hop, 0))
        return max(self.min_confidence, min(1.0, value))

    @classmethod
    def from_env(cls) -> CryptoTraceConfig:
        """Build config from the environment (keys and endpoints; values never hardcoded, R7)."""
        cache = os.environ.get("CRYPTO_CACHE_DIR")
        return cls(
            default_depth=int(os.environ.get("CRYPTO_TRACE_DEFAULT_DEPTH", "5")),
            absolute_max_depth=int(os.environ.get("CRYPTO_TRACE_MAX_DEPTH", "8")),
            breadth_cap=int(os.environ.get("CRYPTO_TRACE_BREADTH_CAP", "25")),
            base_confidence=float(os.environ.get("CRYPTO_TRACE_BASE_CONFIDENCE", "0.6")),
            hop_decay=float(os.environ.get("CRYPTO_TRACE_HOP_DECAY", "0.85")),
            timeout_seconds=float(os.environ.get("CRYPTO_TRACE_TIMEOUT", "30")),
            min_query_interval_seconds=float(os.environ.get("CRYPTO_TRACE_MIN_INTERVAL", "0.25")),
            max_retries=int(os.environ.get("CRYPTO_TRACE_MAX_RETRIES", "3")),
            cache_dir=Path(cache) if cache else None,
            cache_ttl_seconds=int(os.environ.get("CRYPTO_CACHE_TTL_SECONDS", "86400")),
            bitcoin_primary_url=os.environ.get("BITCOIN_PRIMARY_URL")
            or DEFAULT_BITCOIN_PRIMARY_URL,
            bitcoin_fallback_url=(
                os.environ.get("BITCOIN_FALLBACK_URL") or DEFAULT_BITCOIN_FALLBACK_URL
            ),
            bitcoin_fallback_max_pages=int(os.environ.get("BITCOIN_FALLBACK_MAX_PAGES", "10")),
            evm_url=os.environ.get("EVM_EXPLORER_URL") or DEFAULT_EVM_URL,
            evm_chain=os.environ.get("EVM_CHAIN") or "ethereum",
            evm_chainid=int(os.environ.get("EVM_CHAINID", str(DEFAULT_EVM_CHAINID))),
            evm_max_pages_per_address=int(os.environ.get("EVM_MAX_PAGES_PER_ADDRESS", "10")),
            blockchain_com_api_key=os.environ.get("BLOCKCHAIN_COM_API_KEY") or None,
            etherscan_api_key=os.environ.get("ETHERSCAN_API_KEY") or None,
        )
