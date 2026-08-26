"""The blockchain data-source seam: one normalized shape, swappable backends.

The traversal engine is written against :class:`WalletDataSource` — *address ->
its transactions* and *txid -> that transaction* — and knows nothing about which
explorer produced them. Every backend normalizes into :class:`NormalizedTx` (a
list of input and output ``(address, amount)`` pairs, amounts in whole coin units
as ``Decimal``), so a Bitcoin UTXO transaction and an EVM value transfer traverse
through the exact same code.

:class:`CachingWalletSource` wraps any backend so a re-run hits disk, not the
network (caching is mandatory). It caches the *normalized* form, and serialization
here is total and lossless so a cached hop reconstructs identically.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime
from decimal import Decimal
from typing import Any, Protocol, runtime_checkable

from .cache import ResponseCache, cache_key


@dataclass(frozen=True)
class TxIO:
    """One side of a value transfer: an address and the amount it moved.

    ``address`` is ``None`` when the backend could not attribute an address to the
    input/output (e.g. a coinbase input, an ``OP_RETURN`` output, or a
    non-standard script). Such legs are carried but never expanded into a
    counterparty — an address the chain does not name is not a hop.
    """

    address: str | None
    amount: Decimal


@dataclass(frozen=True)
class NormalizedTx:
    """A backend-agnostic transaction: its id, time, and input/output legs.

    ``timestamp`` is timezone-aware UTC (block time) or ``None`` when the backend
    does not report it (e.g. an unconfirmed transaction). Amounts are whole *asset*
    units (never satoshis or wei — normalization happens in the backend).

    ``asset`` names what moved: ``None`` means the chain's native coin (BTC or ETH),
    and the amount is in that coin. A non-``None`` ``asset`` (e.g. ``"USDC"``) means
    the legs carry a **token** amount, scaled by ``asset_decimals`` and issued by the
    contract at ``asset_contract`` — so a token transfer is never silently read as a
    native-coin transfer of the same magnitude (5000 USDC ≠ 5000 ETH). Native
    transfers leave all three ``asset*`` fields ``None``.
    """

    txid: str
    timestamp: datetime | None
    inputs: tuple[TxIO, ...]
    outputs: tuple[TxIO, ...]
    chain: str
    asset: str | None = None
    asset_contract: str | None = None
    asset_decimals: int | None = None

    def total_output(self) -> Decimal:
        """Sum of all output amounts — the transaction's total moved value (in ``asset``)."""
        return sum((leg.amount for leg in self.outputs), start=Decimal(0))


@runtime_checkable
class WalletDataSource(Protocol):
    """The engine's view of a chain: address history and single-tx lookup."""

    chain: str

    def address_transactions(self, address: str) -> list[NormalizedTx]: ...

    def transaction(self, txid: str) -> NormalizedTx: ...


@runtime_checkable
class BitcoinDataSource(WalletDataSource, Protocol):
    """A Bitcoin backend. Named distinctly from EVM for clarity; same surface."""


@runtime_checkable
class EvmDataSource(WalletDataSource, Protocol):
    """An EVM backend (the Etherscan API family). Same surface as Bitcoin."""


# -- (de)serialization for the cache ----------------------------------------


def _io_to_dict(leg: TxIO) -> dict[str, Any]:
    return {"address": leg.address, "amount": str(leg.amount)}


def _io_from_dict(data: dict[str, Any]) -> TxIO:
    return TxIO(address=data["address"], amount=Decimal(data["amount"]))


def tx_to_dict(tx: NormalizedTx) -> dict[str, Any]:
    """Serialize a :class:`NormalizedTx` to a JSON-safe dict (amounts as strings)."""
    return {
        "txid": tx.txid,
        "timestamp": tx.timestamp.isoformat() if tx.timestamp is not None else None,
        "inputs": [_io_to_dict(leg) for leg in tx.inputs],
        "outputs": [_io_to_dict(leg) for leg in tx.outputs],
        "chain": tx.chain,
        "asset": tx.asset,
        "asset_contract": tx.asset_contract,
        "asset_decimals": tx.asset_decimals,
    }


def tx_from_dict(data: dict[str, Any]) -> NormalizedTx:
    """Reconstruct a :class:`NormalizedTx` from :func:`tx_to_dict` output.

    The ``asset*`` fields default to ``None`` when absent, so a cache written before
    asset tracking existed still reconstructs as a native-coin transfer.
    """
    raw_ts = data["timestamp"]
    timestamp = datetime.fromisoformat(raw_ts).astimezone(UTC) if raw_ts is not None else None
    return NormalizedTx(
        txid=data["txid"],
        timestamp=timestamp,
        inputs=tuple(_io_from_dict(leg) for leg in data["inputs"]),
        outputs=tuple(_io_from_dict(leg) for leg in data["outputs"]),
        chain=data["chain"],
        asset=data.get("asset"),
        asset_contract=data.get("asset_contract"),
        asset_decimals=data.get("asset_decimals"),
    )


class CachingWalletSource:
    """Wrap a backend with on-disk caching so a re-run makes zero network calls.

    A cache hit reconstructs the normalized transactions from disk and never calls
    the wrapped backend (so the rate limiter inside the backend's HTTP client is
    never touched on a hit). Only a real miss delegates to ``inner``.
    """

    def __init__(self, inner: WalletDataSource, cache: ResponseCache) -> None:
        self._inner = inner
        self._cache = cache
        self.chain = inner.chain

    def address_transactions(self, address: str) -> list[NormalizedTx]:
        key = cache_key(self._inner.chain, "address", address)
        cached = self._cache.get(key)
        if cached is not None:
            return [tx_from_dict(item) for item in cached]
        txs = self._inner.address_transactions(address)
        self._cache.put(key, [tx_to_dict(tx) for tx in txs])
        return txs

    def transaction(self, txid: str) -> NormalizedTx:
        key = cache_key(self._inner.chain, "transaction", txid)
        cached = self._cache.get(key)
        if cached is not None:
            return tx_from_dict(cached)
        tx = self._inner.transaction(txid)
        self._cache.put(key, tx_to_dict(tx))
        return tx
