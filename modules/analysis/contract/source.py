"""The contract data-source seam: three characterization calls, cached, swappable.

The module is written against :class:`ContractDataSource` — *address -> its
bytecode / source metadata / creation record* — and knows nothing about which
explorer produced them. The real backend is the crypto module's
:class:`~modules.analysis.crypto.evm.EtherscanSource`, extended with exactly these
three calls (no second Etherscan client is built): it structurally satisfies this
protocol.

:class:`CachingContractSource` wraps any backend so a re-run hits disk, not the
network (caching is mandatory, and a free-tier explorer throttles hard). It reuses
the crypto module's :class:`~modules.analysis.crypto.cache.ResponseCache` and
:func:`~modules.analysis.crypto.cache.cache_key`, caching the *normalized* dataclass
form so a cached lookup reconstructs identically.
"""

from __future__ import annotations

from typing import Any, Protocol, runtime_checkable

from modules.analysis.crypto.cache import ResponseCache, cache_key
from modules.analysis.crypto.evm import (
    EvmContractCode,
    EvmContractCreation,
    EvmContractSource,
)


@runtime_checkable
class ContractDataSource(Protocol):
    """The module's view of an EVM explorer: the three characterization calls.

    ``chain`` is the human chain label recorded on entity provenance (e.g.
    ``"ethereum"``). :class:`~modules.analysis.crypto.evm.EtherscanSource` satisfies
    this protocol once extended with the contract calls.
    """

    chain: str

    def contract_code(self, address: str) -> EvmContractCode: ...

    def contract_source(self, address: str) -> EvmContractSource: ...

    def contract_creation(self, address: str) -> EvmContractCreation | None: ...


# -- (de)serialization for the cache ----------------------------------------
#
# _CREATION_NONE marks a cached "no creation record" answer so the absence is a real
# cache hit (zero network calls on re-run), never re-fetched as if it were a miss.
_CREATION_NONE = {"_none": True}


def _code_to_dict(code: EvmContractCode) -> dict[str, Any]:
    return {"address": code.address, "bytecode": code.bytecode}


def _code_from_dict(data: dict[str, Any]) -> EvmContractCode:
    return EvmContractCode(address=data["address"], bytecode=data["bytecode"])


def _source_to_dict(source: EvmContractSource) -> dict[str, Any]:
    return {
        "address": source.address,
        "contract_name": source.contract_name,
        "compiler_version": source.compiler_version,
        "is_verified": source.is_verified,
        "is_proxy": source.is_proxy,
        "implementation": source.implementation,
    }


def _source_from_dict(data: dict[str, Any]) -> EvmContractSource:
    return EvmContractSource(
        address=data["address"],
        contract_name=data["contract_name"],
        compiler_version=data["compiler_version"],
        is_verified=data["is_verified"],
        is_proxy=data["is_proxy"],
        implementation=data["implementation"],
    )


def _creation_to_dict(creation: EvmContractCreation | None) -> dict[str, Any]:
    if creation is None:
        return dict(_CREATION_NONE)
    return {
        "address": creation.address,
        "deployer": creation.deployer,
        "creation_txhash": creation.creation_txhash,
    }


def _creation_from_dict(data: dict[str, Any]) -> EvmContractCreation | None:
    if data.get("_none"):
        return None
    return EvmContractCreation(
        address=data["address"],
        deployer=data["deployer"],
        creation_txhash=data["creation_txhash"],
    )


class CachingContractSource:
    """Wrap a backend with on-disk caching so a re-run makes zero network calls.

    A cache hit reconstructs the dataclass from disk and never calls the wrapped
    backend (so the rate limiter inside the backend's HTTP client is never touched on
    a hit). Only a real miss delegates to ``inner``. A "no creation record" answer is
    cached too, so an EOA/creationless address is not re-queried on every re-run.
    """

    def __init__(self, inner: ContractDataSource, cache: ResponseCache) -> None:
        self._inner = inner
        self._cache = cache
        self.chain = inner.chain

    def contract_code(self, address: str) -> EvmContractCode:
        key = cache_key(self._inner.chain, "contract_code", address)
        cached = self._cache.get(key)
        if cached is not None:
            return _code_from_dict(cached)
        code = self._inner.contract_code(address)
        self._cache.put(key, _code_to_dict(code))
        return code

    def contract_source(self, address: str) -> EvmContractSource:
        key = cache_key(self._inner.chain, "contract_source", address)
        cached = self._cache.get(key)
        if cached is not None:
            return _source_from_dict(cached)
        source = self._inner.contract_source(address)
        self._cache.put(key, _source_to_dict(source))
        return source

    def contract_creation(self, address: str) -> EvmContractCreation | None:
        key = cache_key(self._inner.chain, "contract_creation", address)
        cached = self._cache.get(key)
        if cached is not None:
            return _creation_from_dict(cached)
        creation = self._inner.contract_creation(address)
        self._cache.put(key, _creation_to_dict(creation))
        return creation
