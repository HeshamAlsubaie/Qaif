"""EVM data source: the Etherscan API family (Ethereum and compatible chains).

Targets the **Etherscan V2 API** (``/v2/api``) with an explicit ``chainid``. V1 is
deprecated: a current free key rejects V1 requests, so a V1-written backend would
receive errors, not data, and every EVM trace would silently fail (see
docs/ENVIRONMENT.md §14). V2 unifies all supported chains behind one endpoint
selected by ``chainid`` (1 = Ethereum mainnet).

Etherscan models a transaction as a single ``from -> to`` value transfer, which
maps onto :class:`NormalizedTx` as one input leg and one output leg. ``txlist``
gives an address's external transactions; the JSON-RPC proxy resolves a single
txid. The API key comes only from the environment (R7).

Etherscan reports throttling in-band (``result: "Max rate limit reached"``) rather
than via HTTP 429, so that string is translated into a
:class:`RateLimitedError` — a throttle is never mistaken for "no transactions".
"""

from __future__ import annotations

from datetime import UTC, datetime
from decimal import Decimal
from typing import Any

from .datasource import NormalizedTx, TxIO
from .errors import DataSourceError, RateLimitedError
from .http import JsonHttpClient

_WEI_PER_ETH = Decimal(10) ** 18


def _wei_to_eth(value: Any) -> Decimal:  # noqa: ANN401 (explorer value may be int or str)
    """Convert a wei amount (int or decimal/hex string) to whole ETH as ``Decimal``."""
    if isinstance(value, str) and value.startswith("0x"):
        return Decimal(int(value, 16)) / _WEI_PER_ETH
    return Decimal(int(value)) / _WEI_PER_ETH


class EtherscanSource:
    """EVM backend querying the Etherscan API family for one chain.

    ``chain`` is a human label used for entity provenance and cache keys (e.g.
    ``"ethereum"``); the actual chain is whichever the configured ``base_url``
    serves. Only external value transfers are traversed here — internal traces and
    token transfers are a richer-analysis concern (3.2/4.3), deliberately out of
    scope for this fund-flow engine.
    """

    def __init__(
        self,
        base_url: str,
        http: JsonHttpClient,
        api_key: str | None = None,
        chain: str = "ethereum",
        chainid: int = 1,
    ) -> None:
        self._base = base_url.rstrip("/")
        self._http = http
        self._api_key = api_key
        self.chain = chain
        self._chainid = chainid

    def _key(self) -> str:
        return f"&apikey={self._api_key}" if self._api_key else ""

    def address_transactions(self, address: str) -> list[NormalizedTx]:
        url = (
            f"{self._base}?chainid={self._chainid}&module=account&action=txlist&address={address}"
            f"&startblock=0&endblock=99999999&sort=asc{self._key()}"
        )
        payload = self._http.get_json(url)
        result = payload.get("result") if isinstance(payload, dict) else None
        if isinstance(result, str):
            if "rate limit" in result.lower():
                raise RateLimitedError(f"etherscan throttled for {address}: {result}")
            # "No transactions found" is an empty history, not an error.
            if "no transactions" in result.lower():
                return []
            raise DataSourceError(f"etherscan error for {address}: {result}")
        if not isinstance(result, list):
            raise DataSourceError(f"unexpected txlist shape for {address}")
        return [self._parse_txlist(tx) for tx in result if isinstance(tx, dict)]

    def transaction(self, txid: str) -> NormalizedTx:
        url = (
            f"{self._base}?chainid={self._chainid}&module=proxy"
            f"&action=eth_getTransactionByHash&txhash={txid}{self._key()}"
        )
        payload = self._http.get_json(url)
        result = payload.get("result") if isinstance(payload, dict) else None
        if not isinstance(result, dict):
            raise DataSourceError(f"transaction {txid} not found or malformed")
        amount = _wei_to_eth(result.get("value", "0x0"))
        sender = result.get("from")
        receiver = result.get("to")
        return NormalizedTx(
            txid=str(result.get("hash", txid)),
            timestamp=None,  # the proxy call carries no block time
            inputs=(TxIO(address=sender, amount=amount),),
            outputs=(TxIO(address=receiver, amount=amount),),
            chain=self.chain,
        )

    def _parse_txlist(self, tx: dict[str, Any]) -> NormalizedTx:
        amount = _wei_to_eth(tx.get("value", "0"))
        raw_ts = tx.get("timeStamp")
        timestamp = datetime.fromtimestamp(int(raw_ts), tz=UTC) if raw_ts is not None else None
        receiver = tx.get("to") or None  # contract-creation tx has an empty `to`
        return NormalizedTx(
            txid=str(tx.get("hash", "")),
            timestamp=timestamp,
            inputs=(TxIO(address=tx.get("from"), amount=amount),),
            outputs=(TxIO(address=receiver, amount=amount),),
            chain=self.chain,
        )
