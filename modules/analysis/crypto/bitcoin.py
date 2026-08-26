"""Bitcoin data sources: Blockstream (primary) and Blockchain.com (fallback).

Both normalize their very different JSON shapes into :class:`NormalizedTx`. The
:class:`FallbackBitcoinSource` composes them: it tries the primary and, on a
rate-limit or any data-source error, transparently switches to the fallback — and
*records* that it did so (a silent backend switch would hide a data-provenance
detail an investigator may need). Every switch is captured in
:attr:`FallbackBitcoinSource.fallback_events`.

Priority follows what makes a successful verified call, not what carries a key:
the keyless Blockstream Esplora API is verified working and is primary; the
Blockchain.com Data API path as wired 404s on a live call and is the fallback (its
key is retained for that slot, unused until the endpoint path is fixed). See
docs/ENVIRONMENT.md §14.
"""

from __future__ import annotations

from decimal import Decimal
from typing import Any

from .datasource import NormalizedTx, TxIO, WalletDataSource
from .errors import DataSourceError, RateLimitedError
from .http import JsonHttpClient

_SATOSHIS_PER_BTC = Decimal(10) ** 8


def _sats_to_btc(value: Any) -> Decimal:  # noqa: ANN401 (explorer value may be int or str)
    """Convert an integer satoshi amount to whole BTC as an exact ``Decimal``."""
    return Decimal(int(value)) / _SATOSHIS_PER_BTC


def _from_unix(value: Any) -> Any:  # noqa: ANN401 (block time may be absent)
    from datetime import UTC, datetime

    if value is None:
        return None
    return datetime.fromtimestamp(int(value), tz=UTC)


class BlockchainComSource:
    """Fallback Bitcoin backend — the Blockchain.com Data API (blockchain.info).

    ``rawaddr`` returns an address's transactions; ``rawtx`` returns one tx. The
    API key (if configured, R7) raises the rate limit but is not required. This
    backend is the *fallback*: its Data API path as wired returns 404 on a live
    call (see docs/ENVIRONMENT.md §14), so it must not gate a trace.
    """

    chain = "bitcoin"

    def __init__(self, base_url: str, http: JsonHttpClient, api_key: str | None = None) -> None:
        self._base = base_url.rstrip("/")
        self._http = http
        self._api_key = api_key

    def _suffix(self) -> str:
        key = f"&api_code={self._api_key}" if self._api_key else ""
        return f"?format=json{key}"

    def address_transactions(self, address: str) -> list[NormalizedTx]:
        payload = self._http.get_json(f"{self._base}/rawaddr/{address}{self._suffix()}")
        if not isinstance(payload, dict):
            raise DataSourceError(f"unexpected rawaddr shape for {address}")
        raw_txs = payload.get("txs", [])
        return [self._parse(tx) for tx in raw_txs if isinstance(tx, dict)]

    def transaction(self, txid: str) -> NormalizedTx:
        payload = self._http.get_json(f"{self._base}/rawtx/{txid}{self._suffix()}")
        if not isinstance(payload, dict):
            raise DataSourceError(f"unexpected rawtx shape for {txid}")
        return self._parse(payload)

    def _parse(self, tx: dict[str, Any]) -> NormalizedTx:
        inputs = tuple(
            TxIO(
                address=(prev := inp.get("prev_out") or {}).get("addr"),
                amount=_sats_to_btc(prev.get("value", 0)),
            )
            for inp in tx.get("inputs", [])
            if isinstance(inp, dict)
        )
        outputs = tuple(
            TxIO(address=out.get("addr"), amount=_sats_to_btc(out.get("value", 0)))
            for out in tx.get("out", [])
            if isinstance(out, dict)
        )
        return NormalizedTx(
            txid=str(tx.get("hash", "")),
            timestamp=_from_unix(tx.get("time")),
            inputs=inputs,
            outputs=outputs,
            chain=self.chain,
        )


class BlockstreamSource:
    """Primary Bitcoin backend — the keyless Blockstream Esplora API.

    ``/address/{a}/txs`` returns recent transactions; ``/tx/{txid}`` returns one.
    No API key exists or is needed. It is the *primary* because it succeeds on a
    real call (verified live, docs/ENVIRONMENT.md §14) — a working keyless source
    beats a broken keyed one.
    """

    chain = "bitcoin"

    def __init__(self, base_url: str, http: JsonHttpClient) -> None:
        self._base = base_url.rstrip("/")
        self._http = http

    def address_transactions(self, address: str) -> list[NormalizedTx]:
        payload = self._http.get_json(f"{self._base}/address/{address}/txs")
        if not isinstance(payload, list):
            raise DataSourceError(f"unexpected esplora address shape for {address}")
        return [self._parse(tx) for tx in payload if isinstance(tx, dict)]

    def transaction(self, txid: str) -> NormalizedTx:
        payload = self._http.get_json(f"{self._base}/tx/{txid}")
        if not isinstance(payload, dict):
            raise DataSourceError(f"unexpected esplora tx shape for {txid}")
        return self._parse(payload)

    def _parse(self, tx: dict[str, Any]) -> NormalizedTx:
        inputs = tuple(
            TxIO(
                address=(prev := vin.get("prevout") or {}).get("scriptpubkey_address"),
                amount=_sats_to_btc(prev.get("value", 0)),
            )
            for vin in tx.get("vin", [])
            if isinstance(vin, dict)
        )
        outputs = tuple(
            TxIO(
                address=vout.get("scriptpubkey_address"),
                amount=_sats_to_btc(vout.get("value", 0)),
            )
            for vout in tx.get("vout", [])
            if isinstance(vout, dict)
        )
        status = tx.get("status") or {}
        block_time = status.get("block_time") if isinstance(status, dict) else None
        return NormalizedTx(
            txid=str(tx.get("txid", "")),
            timestamp=_from_unix(block_time),
            inputs=inputs,
            outputs=outputs,
            chain=self.chain,
        )


class FallbackBitcoinSource:
    """Try the primary Bitcoin backend; fall back to the keyless one on failure.

    The fallback engages on :class:`RateLimitedError` (the primary throttled) and on
    any other :class:`DataSourceError` (the primary erred). Each engagement is
    recorded in :attr:`fallback_events` so the module can surface that a hop was
    resolved by the fallback rather than the primary.
    """

    chain = "bitcoin"

    def __init__(self, primary: WalletDataSource, fallback: WalletDataSource) -> None:
        self._primary = primary
        self._fallback = fallback
        self.fallback_events: list[str] = []

    def address_transactions(self, address: str) -> list[NormalizedTx]:
        try:
            return self._primary.address_transactions(address)
        except (RateLimitedError, DataSourceError) as exc:
            self.fallback_events.append(f"address {address}: primary failed ({exc}); used fallback")
            return self._fallback.address_transactions(address)

    def transaction(self, txid: str) -> NormalizedTx:
        try:
            return self._primary.transaction(txid)
        except (RateLimitedError, DataSourceError) as exc:
            self.fallback_events.append(f"tx {txid}: primary failed ({exc}); used fallback")
            return self._fallback.transaction(txid)
