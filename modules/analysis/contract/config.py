"""Configuration for the contract-characterization module: endpoint, key, caps.

This module reuses the crypto module's Etherscan V2 backend (same auth, same
5-calls/second ceiling, same cache), so its configuration mirrors the EVM-relevant
subset of :class:`modules.analysis.crypto.config.CryptoTraceConfig` — the Etherscan
V2 endpoint (V1 is deprecated), the chain label/id, and the free-tier rate ceiling.

API keys come *only* from the environment (R7); their names live in ``.env.example``
with empty values and never appear in source. Confidences are declared here because
every emitted entity/relationship/finding is probabilistic (R4): a directly observed,
immutable fact (bytecode exists; the deployer that created the contract) is scored
higher than a time-of-observation fact (a proxy's current implementation, which can
be changed after we look).
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

# Reuse the crypto module's public defaults so the two never drift on the shared
# Etherscan V2 endpoint / chain id (docs/ENVIRONMENT.md §14).
from modules.analysis.crypto.config import DEFAULT_EVM_CHAINID, DEFAULT_EVM_URL

# The Etherscan free tier rate-limits at 5 calls/second (docs/ENVIRONMENT.md §14).
# The contract path floors its rate limiter at this interval, exactly as the crypto
# EVM path does, so the ceiling holds even if a global interval is configured lower.
ETHERSCAN_MAX_CALLS_PER_SEC = 5
ETHERSCAN_MIN_INTERVAL_SECONDS = 1.0 / ETHERSCAN_MAX_CALLS_PER_SEC


@dataclass(frozen=True)
class ContractAnalysisConfig:
    """Runtime configuration for contract characterization against Etherscan V2.

    * ``base_confidence`` — score for a directly observed, immutable fact (bytecode
      presence; deployer/creation from ``getcontractcreation``).
    * ``proxy_confidence`` — score for the ``PROXIES`` link and the implementation
      Wallet: strictly lower than ``base_confidence`` because a proxy's implementation
      is a *time-of-observation* fact that can change after we look.
    * ``timeout_seconds`` / ``min_query_interval_seconds`` / ``max_retries`` — HTTP
      timeout, the throttle floor (raised to the 5/s ceiling on the Etherscan path),
      and 429 back-off retries.
    * ``cache_dir`` / ``cache_ttl_seconds`` — a re-run must not re-query (caching is
      mandatory); ``None`` selects a per-user default directory.
    * ``evm_url`` / ``evm_chain`` / ``evm_chainid`` — swappable Etherscan V2 endpoint,
      human chain label recorded on entities, and the chain id (1 = Ethereum mainnet).
    * ``etherscan_api_key`` — from env only (R7).
    """

    base_confidence: float = 0.9
    proxy_confidence: float = 0.7
    timeout_seconds: float = 30.0
    min_query_interval_seconds: float = 0.25
    max_retries: int = 3
    cache_dir: Path | None = None
    cache_ttl_seconds: int = 86_400
    evm_url: str = DEFAULT_EVM_URL
    evm_chain: str = "ethereum"
    evm_chainid: int = DEFAULT_EVM_CHAINID
    etherscan_api_key: str | None = None

    def __post_init__(self) -> None:
        """Reject a nonsensical confidence configuration loudly at construction."""
        for name in ("base_confidence", "proxy_confidence"):
            value = getattr(self, name)
            if not 0.0 <= value <= 1.0:
                raise ValueError(f"{name} must be within [0, 1]; got {value}")
        if self.proxy_confidence > self.base_confidence:
            raise ValueError(
                "proxy_confidence must not exceed base_confidence: a time-of-observation "
                "proxy link is weaker evidence than a directly observed, immutable fact"
            )

    def evm_rate_interval(self) -> float:
        """Min seconds between Etherscan calls: the 5/s ceiling floors the global interval.

        Enforces ``<= 5 calls/second`` on the Etherscan path even if the global
        ``min_query_interval_seconds`` is configured faster, while still honouring a
        stricter (slower) global setting. Identical policy to the crypto EVM path.
        """
        return max(self.min_query_interval_seconds, ETHERSCAN_MIN_INTERVAL_SECONDS)

    @classmethod
    def from_env(cls) -> ContractAnalysisConfig:
        """Build config from the environment (key and endpoint; values never hardcoded, R7)."""
        cache = os.environ.get("CONTRACT_CACHE_DIR") or os.environ.get("CRYPTO_CACHE_DIR")
        return cls(
            base_confidence=float(os.environ.get("CONTRACT_BASE_CONFIDENCE", "0.9")),
            proxy_confidence=float(os.environ.get("CONTRACT_PROXY_CONFIDENCE", "0.7")),
            timeout_seconds=float(os.environ.get("CRYPTO_TRACE_TIMEOUT", "30")),
            min_query_interval_seconds=float(os.environ.get("CRYPTO_TRACE_MIN_INTERVAL", "0.25")),
            max_retries=int(os.environ.get("CRYPTO_TRACE_MAX_RETRIES", "3")),
            cache_dir=Path(cache) if cache else None,
            cache_ttl_seconds=int(os.environ.get("CRYPTO_CACHE_TTL_SECONDS", "86400")),
            evm_url=os.environ.get("EVM_EXPLORER_URL") or DEFAULT_EVM_URL,
            evm_chain=os.environ.get("EVM_CHAIN") or "ethereum",
            evm_chainid=int(os.environ.get("EVM_CHAINID", str(DEFAULT_EVM_CHAINID))),
            etherscan_api_key=os.environ.get("ETHERSCAN_API_KEY") or None,
        )
