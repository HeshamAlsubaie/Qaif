"""Crypto-tracing analysis module (Layer 3): ``analysis.crypto``, probabilistic.

An in-house, multi-hop cryptocurrency funds-tracing engine — no external
flow-tracing service, so every hop is explainable in court. Backends sit behind a
swappable data-source seam (Bitcoin: Blockchain.com primary with a keyless
Blockstream fallback; EVM: the Etherscan API family). Output is probabilistic
(R4): Wallet/Transaction entities and Wallet --FUNDED--> Wallet relationships, each
carrying a confidence, with every finding in the probabilistic tier. The module
never labels wallets as exchanges/mixers/services — that is a 3.2/4.3 concern.
"""

from __future__ import annotations

from .bitcoin import BlockchainComSource, BlockstreamSource, FallbackBitcoinSource
from .cache import RateLimiter, ResponseCache, cache_key
from .config import CryptoTraceConfig
from .datasource import (
    BitcoinDataSource,
    CachingWalletSource,
    EvmDataSource,
    NormalizedTx,
    TxIO,
    WalletDataSource,
)
from .engine import Direction, TraceResult, TraversalEngine
from .errors import (
    CryptoTraceError,
    DataSourceError,
    RateLimitedError,
    ReferenceError,
)
from .evm import (
    EtherscanSource,
    EtherscanTruncation,
    EvmContractCode,
    EvmContractCreation,
    EvmContractSource,
)
from .ipv4 import pin_ipv4
from .module import CryptoTraceModule, TraceRequest, build_module

__all__ = [
    "BitcoinDataSource",
    "BlockchainComSource",
    "BlockstreamSource",
    "CachingWalletSource",
    "CryptoTraceConfig",
    "CryptoTraceError",
    "CryptoTraceModule",
    "DataSourceError",
    "Direction",
    "EtherscanSource",
    "EtherscanTruncation",
    "EvmContractCode",
    "EvmContractCreation",
    "EvmContractSource",
    "EvmDataSource",
    "FallbackBitcoinSource",
    "NormalizedTx",
    "RateLimitedError",
    "RateLimiter",
    "ReferenceError",
    "ResponseCache",
    "TraceRequest",
    "TraceResult",
    "TraversalEngine",
    "TxIO",
    "WalletDataSource",
    "build_module",
    "cache_key",
    "pin_ipv4",
]
