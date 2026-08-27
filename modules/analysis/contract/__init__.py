"""Contract-characterization analysis module (Layer 3): ``analysis.contract``, probabilistic.

Characterizes an EVM contract address and its provenance against the Etherscan V2
backend reused from the crypto module (same auth, 5/s ceiling, and cache — no second
Etherscan client is built). Output is probabilistic (R4): the address as a ``Wallet``
with an ``is_contract`` attribute (per the §15 decision — NOT a new ``SmartContract``
entity type), a deployer ``Wallet`` with a ``DEPLOYED`` edge citing the creation tx,
and, for a proxy, an implementation ``Wallet`` with a ``PROXIES`` edge. Every entity,
relationship, and finding carries a confidence.

Deliberately narrow: it characterizes a contract and its provenance. It does NOT
decompile bytecode, do vulnerability analysis, or simulate execution — and it never
infers the behavior of an unverified contract.
"""

from __future__ import annotations

from .config import ContractAnalysisConfig
from .errors import ContractReferenceError
from .module import ContractAnalysisModule, ContractRequest, build_module
from .source import CachingContractSource, ContractDataSource

__all__ = [
    "CachingContractSource",
    "ContractAnalysisConfig",
    "ContractAnalysisModule",
    "ContractDataSource",
    "ContractReferenceError",
    "ContractRequest",
    "build_module",
]
