"""Bitcoin data sources: Blockstream (primary) and Blockchain.com (fallback).

Both normalize their very different JSON shapes into :class:`NormalizedTx`. The
:class:`FallbackBitcoinSource` composes them: it tries the primary and, on a
rate-limit or any data-source error, transparently switches to the fallback — and
*records* that it did so (a silent backend switch would hide a data-provenance
detail an investigator may need). Every switch is captured in
:attr:`FallbackBitcoinSource.fallback_events`.

Priority follows what makes a successful verified call, not what carries a key:
the keyless Blockstream Esplora API is verified working and is primary; the
authenticated Blockchain.com Explorer Gateway is the fallback. The gateway's
rate limits are not numerically documented, so it cannot be trusted to tolerate
multi-hop volume the way Blockstream is verified to — hence fallback, not primary.
See docs/ENVIRONMENT.md §14.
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


_GATEWAY_PAGE_LIMIT = 50  # the gateway's documented maximum page size (limit)


class BlockchainComSource:
    """Fallback Bitcoin backend — the authenticated Blockchain.com Explorer Gateway.

    Talks to ``…/explorer-gateway-kt`` (Haskoin-backed). Both endpoints are ``POST``
    with a JSON body — the gateway models a *read* as POST-as-query (it never
    mutates remote state):

    * ``POST /btc/address/transactions`` — body ``{address, limit, offset}``,
      returning ``{transactions: [...], limit, offset}``. It is **offset-paginated**
      (``offset`` 0, 50, 100 …), not page-numbered; an ``offset`` past the last page
      returns an ``{"error": …}`` body rather than an empty list, so pagination stops
      when a page returns fewer than ``limit`` rows (the natural last page).
    * ``POST /btc/transaction`` — body ``{txId}``, returning one
      ``HaskoinTransactionResponse``.

    The API key is sent in the ``X-Explorer-Auth-Key`` **header** (env-sourced, R7 —
    never a query parameter, never hardcoded). ``max_pages`` bounds pagination so a
    high-volume address (the Satoshi genesis address has 65k+ txs = 1300+ pages)
    cannot trigger a self-inflicted DoS; the engine's ``breadth_cap`` trims expansion
    regardless, so a bounded fetch loses no reachable counterparty in practice.

    Field mapping is verified against live responses (docs/ENVIRONMENT.md §14):
    ``txId`` → txid, ``time`` (unix, nullable) → timestamp, ``inputs[].{address,
    value}`` and ``outputs[].{address, value}`` → legs, ``value`` in satoshis.
    """

    chain = "bitcoin"

    def __init__(
        self,
        base_url: str,
        http: JsonHttpClient,
        api_key: str | None = None,
        max_pages: int = 10,
    ) -> None:
        self._base = base_url.rstrip("/")
        self._http = http
        self._api_key = api_key
        self._max_pages = max(1, max_pages)

    def _headers(self) -> dict[str, str]:
        return {"X-Explorer-Auth-Key": self._api_key} if self._api_key else {}

    def address_transactions(self, address: str) -> list[NormalizedTx]:
        """Fetch an address's transactions, following offset pages up to ``max_pages``.

        Stops at the first short page (fewer than ``limit`` rows) — the natural end.
        A missing ``transactions`` array is treated as end-of-pages *after* the first
        page (the gateway signals "past the end" with an error body) but as a hard
        :class:`DataSourceError` on the first page, so a genuine failure to read the
        seed is never mistaken for an address with no history.
        """
        collected: list[NormalizedTx] = []
        for page in range(self._max_pages):
            offset = page * _GATEWAY_PAGE_LIMIT
            payload = self._http.post_json(
                f"{self._base}/btc/address/transactions",
                {"address": address, "limit": _GATEWAY_PAGE_LIMIT, "offset": offset},
                self._headers(),
            )
            rows = payload.get("transactions") if isinstance(payload, dict) else None
            if not isinstance(rows, list):
                if page == 0:
                    raise DataSourceError(
                        f"unexpected address-transactions shape for {address}: {payload!r}"
                    )
                break  # past the last page — the gateway returned an error/empty body
            collected.extend(self._parse(tx) for tx in rows if isinstance(tx, dict))
            if len(rows) < _GATEWAY_PAGE_LIMIT:
                break  # a short page is the last page
        return collected

    def transaction(self, txid: str) -> NormalizedTx:
        payload = self._http.post_json(
            f"{self._base}/btc/transaction", {"txId": txid}, self._headers()
        )
        if not isinstance(payload, dict) or "txId" not in payload:
            raise DataSourceError(f"unexpected transaction shape for {txid}: {payload!r}")
        return self._parse(payload)

    def _parse(self, tx: dict[str, Any]) -> NormalizedTx:
        inputs = tuple(
            TxIO(address=inp.get("address"), amount=_sats_to_btc(inp.get("value") or 0))
            for inp in tx.get("inputs", [])
            if isinstance(inp, dict)
        )
        outputs = tuple(
            TxIO(address=out.get("address"), amount=_sats_to_btc(out.get("value") or 0))
            for out in tx.get("outputs", [])
            if isinstance(out, dict)
        )
        return NormalizedTx(
            txid=str(tx.get("txId", "")),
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
