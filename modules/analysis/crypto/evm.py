"""EVM data source: the Etherscan API family (Ethereum and compatible chains).

Targets the **Etherscan V2 API** (``/v2/api``) with an explicit ``chainid``. V1 is
deprecated: a current free key rejects V1 requests, so a V1-written backend would
receive errors, not data, and every EVM trace would silently fail (see
docs/ENVIRONMENT.md §14). V2 unifies all supported chains behind one endpoint
selected by ``chainid`` (1 = Ethereum mainnet).

An address's history is read from three ``account`` actions, each mapped onto
:class:`NormalizedTx`:

* ``txlist`` — external (native ETH) value transfers.
* ``txlistinternal`` — internal (native ETH) transfers triggered by contract calls.
* ``tokentx`` — ERC-20 token transfers. These carry a **token** amount, not ETH, so
  the resulting ``NormalizedTx`` records ``asset``/``asset_contract``/``asset_decimals``
  and the amount is scaled by the token's decimals — a token flow is never conflated
  with a native-coin flow of the same magnitude.

**Pagination (forensic integrity).** The Etherscan free tier caps results at **1,000
records per request** (dropped from 10,000 on 2026-07-01) and requires ``page``/
``offset`` pagination. A single unpaginated request therefore **silently truncates** a
busy address's history — missing evidence with no error. Each action is paged with
``offset`` = ``page_size`` until a short page ends the set. If the per-address page cap
(``max_pages``) is reached with a still-full final page, an :class:`EtherscanTruncation`
is recorded so the module can surface — never hide — that the history was capped and
transactions beyond the cap were not retrieved.

Etherscan reports throttling in-band (``result: "Max rate limit reached"``) rather
than via HTTP 429, so that string is translated into a :class:`RateLimitedError` — a
throttle is never mistaken for "no transactions". The API key comes only from the
environment (R7).
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime
from decimal import Decimal
from typing import Any

from .datasource import NormalizedTx, TxIO
from .errors import DataSourceError, RateLimitedError
from .http import JsonHttpClient

_WEI_PER_ETH = Decimal(10) ** 18

# The Etherscan free-tier per-request record cap (dropped from 10,000 to 1,000 on
# 2026-07-01). Used as the pagination page size / offset (docs/ENVIRONMENT.md §14).
_DEFAULT_PAGE_SIZE = 1000

# The account actions traversed for an address, each paginated independently.
_ACTION_TXLIST = "txlist"
_ACTION_INTERNAL = "txlistinternal"
_ACTION_TOKENTX = "tokentx"


def _wei_to_eth(value: Any) -> Decimal:  # noqa: ANN401 (explorer value may be int or str)
    """Convert a wei amount (int or decimal/hex string) to whole ETH as ``Decimal``."""
    if isinstance(value, str) and value.startswith("0x"):
        return Decimal(int(value, 16)) / _WEI_PER_ETH
    return Decimal(int(value)) / _WEI_PER_ETH


@dataclass(frozen=True)
class EtherscanTruncation:
    """Record that one address/action hit the per-address page cap (never silent).

    ``records_retrieved`` were returned up to the cap of ``page_cap`` pages; there may
    be more transactions on the chain that were **not** retrieved. The module turns
    this into a probabilistic finding so the investigator sees the history was capped.
    """

    address: str
    action: str
    records_retrieved: int
    page_cap: int


@dataclass(frozen=True)
class EvmContractCode:
    """The bytecode at an address, from ``eth_getCode`` — the is_contract oracle.

    ``bytecode`` is the raw hex the node returned. An empty program (``"0x"`` or
    ``""``) means the address holds no code: it is an externally-owned account
    (EOA), not a contract. Any non-empty program means bytecode is deployed there.
    :attr:`is_contract` states only that fact — it is NOT a statement that the
    contract is malicious, novel, or even reachable.
    """

    address: str
    bytecode: str

    @property
    def is_contract(self) -> bool:
        """True iff deployed bytecode exists at the address (bytecode ≠ ``0x``)."""
        return self.bytecode not in ("", "0x", "0X")


# The sentinel Etherscan returns in the ABI field when a contract's source has not
# been published/verified. Matched exactly so a real (verified) ABI is never mistaken
# for the unverified sentinel.
_UNVERIFIED_ABI = "Contract source code not verified"


@dataclass(frozen=True)
class EvmContractSource:
    """A contract's source/ABI metadata from ``getsourcecode`` (never the bytecode).

    ``is_verified`` is False when Etherscan reports the source was never published
    (:data:`_UNVERIFIED_ABI`) — in that case the contract's *behavior is unknown* and
    must not be inferred; ``contract_name``/``compiler_version`` are typically empty.
    ``is_proxy``/``implementation`` surface a proxy's delegate address: a proxy hides
    its real logic behind another contract, and that link is time-of-observation (a
    proxy's implementation can be changed later). The full ``SourceCode`` text is
    deliberately NOT retained — this module characterizes provenance, it does not
    decompile or read source.
    """

    address: str
    contract_name: str
    compiler_version: str
    is_verified: bool
    is_proxy: bool
    implementation: str | None


@dataclass(frozen=True)
class EvmContractCreation:
    """Deployer + creation transaction of a contract, from ``getcontractcreation``.

    ``deployer`` is the address that created the contract (``contractCreator``) and
    ``creation_txhash`` is the transaction that did so (``txHash``) — the immutable,
    on-chain provenance of the contract's existence. ``None`` from the source means
    the endpoint returned no creation record (e.g. an EOA, or an address the explorer
    has no creation data for); the module surfaces that as a visible limitation.
    """

    address: str
    deployer: str
    creation_txhash: str


class EtherscanSource:
    """EVM backend querying the Etherscan API family for one chain.

    ``chain`` is a human label used for entity provenance and cache keys (e.g.
    ``"ethereum"``); the actual chain is whichever the configured ``base_url`` serves.
    External, internal, and ERC-20 token transfers are all traversed. ``max_pages``
    bounds pagination per address/action; ``page_size`` is the per-request record cap.
    """

    def __init__(
        self,
        base_url: str,
        http: JsonHttpClient,
        api_key: str | None = None,
        chain: str = "ethereum",
        chainid: int = 1,
        max_pages: int = 10,
        page_size: int = _DEFAULT_PAGE_SIZE,
    ) -> None:
        self._base = base_url.rstrip("/")
        self._http = http
        self._api_key = api_key
        self.chain = chain
        self._chainid = chainid
        self._max_pages = max(1, max_pages)
        self._page_size = max(1, page_size)
        # Populated during traversal; read by the module to surface truncation findings
        # (mirrors FallbackBitcoinSource.fallback_events). One source instance per trace.
        self.truncation_events: list[EtherscanTruncation] = []

    def _key(self) -> str:
        return f"&apikey={self._api_key}" if self._api_key else ""

    def address_transactions(self, address: str) -> list[NormalizedTx]:
        """All of *address*'s transfers: external + internal ETH, and ERC-20 tokens.

        Each action is paginated to exhaustion (or to the per-address page cap, which
        records an :class:`EtherscanTruncation`). External/internal transfers are native
        ETH; token transfers carry their asset so amounts are never conflated.
        """
        txs: list[NormalizedTx] = []
        txs.extend(self._parse_txlist(row) for row in self._account_rows(_ACTION_TXLIST, address))
        txs.extend(self._parse_txlist(row) for row in self._account_rows(_ACTION_INTERNAL, address))
        txs.extend(self._parse_tokentx(row) for row in self._account_rows(_ACTION_TOKENTX, address))
        return txs

    def _account_rows(self, action: str, address: str) -> list[dict[str, Any]]:
        """Fetch every row for *address*/*action*, following ``page``/``offset`` pages.

        Stops at the first short page (fewer than ``page_size`` rows — the natural end).
        If the ``max_pages`` cap is reached with a still-full final page, records an
        :class:`EtherscanTruncation` rather than silently dropping the remainder.
        """
        rows: list[dict[str, Any]] = []
        truncated = False
        for page in range(1, self._max_pages + 1):
            url = (
                f"{self._base}?chainid={self._chainid}&module=account&action={action}"
                f"&address={address}&startblock=0&endblock=99999999"
                f"&page={page}&offset={self._page_size}&sort=asc{self._key()}"
            )
            payload = self._http.get_json(url)
            result = payload.get("result") if isinstance(payload, dict) else None
            if isinstance(result, str):
                lowered = result.lower()
                if "rate limit" in lowered:
                    raise RateLimitedError(
                        f"etherscan throttled for {address} ({action}): {result}"
                    )
                # "No transactions found" / "No records found" is an empty page, not an error.
                if "no transactions" in lowered or "no records" in lowered:
                    break
                raise DataSourceError(f"etherscan error for {address} ({action}): {result}")
            if not isinstance(result, list):
                raise DataSourceError(f"unexpected {action} shape for {address}")
            rows.extend(row for row in result if isinstance(row, dict))
            if len(result) < self._page_size:
                break  # a short page is the last page — the set is exhausted
            if page == self._max_pages:
                truncated = True  # full final page at the cap: more may exist, unretrieved
        if truncated:
            self.truncation_events.append(
                EtherscanTruncation(address, action, len(rows), self._max_pages)
            )
        return rows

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

    # -- contract characterization (module=proxy/contract; used by analysis.contract) --

    def contract_code(self, address: str) -> EvmContractCode:
        """Fetch deployed bytecode at *address* (``proxy``/``eth_getCode``) — the EOA oracle.

        Returns the raw bytecode so the caller can decide is_contract (empty ``0x`` =>
        EOA). Raises :class:`DataSourceError` if the node returns no ``result`` string —
        a hop that could not be read is never returned as an empty (EOA) success.
        """
        url = (
            f"{self._base}?chainid={self._chainid}&module=proxy"
            f"&action=eth_getCode&address={address}&tag=latest{self._key()}"
        )
        payload = self._http.get_json(url)
        result = payload.get("result") if isinstance(payload, dict) else None
        if not isinstance(result, str):
            raise DataSourceError(f"eth_getCode for {address} returned no bytecode result")
        lowered = result.lower()
        if "rate limit" in lowered:
            raise RateLimitedError(f"etherscan throttled for {address} (eth_getCode): {result}")
        return EvmContractCode(address=address, bytecode=result)

    def contract_source(self, address: str) -> EvmContractSource:
        """Fetch source/ABI metadata for *address* (``contract``/``getsourcecode``).

        Reads ``result[0]``'s ContractName/CompilerVersion/ABI/Proxy/Implementation.
        An ABI equal to :data:`_UNVERIFIED_ABI` means the source was never published —
        ``is_verified`` is False and behavior must not be inferred. Raises
        :class:`DataSourceError` when Etherscan reports an error (``result`` is a
        message string) or the shape is unexpected — never a silent empty success.
        """
        url = (
            f"{self._base}?chainid={self._chainid}&module=contract"
            f"&action=getsourcecode&address={address}{self._key()}"
        )
        payload = self._http.get_json(url)
        result = payload.get("result") if isinstance(payload, dict) else None
        if isinstance(result, str):
            lowered = result.lower()
            if "rate limit" in lowered:
                raise RateLimitedError(
                    f"etherscan throttled for {address} (getsourcecode): {result}"
                )
            raise DataSourceError(f"etherscan getsourcecode error for {address}: {result}")
        if not isinstance(result, list) or not result or not isinstance(result[0], dict):
            raise DataSourceError(f"unexpected getsourcecode shape for {address}")
        row = result[0]
        abi = str(row.get("ABI", "")).strip()
        implementation = str(row.get("Implementation", "")).strip()
        return EvmContractSource(
            address=address,
            contract_name=str(row.get("ContractName", "")).strip(),
            compiler_version=str(row.get("CompilerVersion", "")).strip(),
            is_verified=bool(abi) and abi != _UNVERIFIED_ABI,
            is_proxy=str(row.get("Proxy", "0")).strip() == "1",
            implementation=implementation or None,
        )

    def contract_creation(self, address: str) -> EvmContractCreation | None:
        """Fetch deployer + creation tx for *address* (``contract``/``getcontractcreation``).

        Returns ``None`` when the endpoint reports no creation record (an EOA, or an
        address with no creation data) — the module turns that into a visible
        limitation rather than inventing a deployer. Raises :class:`DataSourceError`
        only on an outright error/throttle, never for a legitimately empty result.
        """
        url = (
            f"{self._base}?chainid={self._chainid}&module=contract"
            f"&action=getcontractcreation&contractaddresses={address}{self._key()}"
        )
        payload = self._http.get_json(url)
        result = payload.get("result") if isinstance(payload, dict) else None
        if isinstance(result, str):
            lowered = result.lower()
            if "rate limit" in lowered:
                raise RateLimitedError(
                    f"etherscan throttled for {address} (getcontractcreation): {result}"
                )
            # "No data found" is a legitimate empty answer (e.g. an EOA), not an error.
            if "no data" in lowered or "not found" in lowered:
                return None
            raise DataSourceError(f"etherscan getcontractcreation error for {address}: {result}")
        if not isinstance(result, list) or not result or not isinstance(result[0], dict):
            return None
        row = result[0]
        deployer = str(row.get("contractCreator", "")).strip()
        txhash = str(row.get("txHash", "")).strip()
        if not deployer or not txhash:
            return None
        return EvmContractCreation(address=address, deployer=deployer, creation_txhash=txhash)

    def _parse_txlist(self, tx: dict[str, Any]) -> NormalizedTx:
        """Parse an external or internal (native-ETH) transfer row. ``asset`` stays native."""
        amount = _wei_to_eth(tx.get("value", "0"))
        raw_ts = tx.get("timeStamp")
        timestamp = datetime.fromtimestamp(int(raw_ts), tz=UTC) if raw_ts is not None else None
        receiver = tx.get("to") or None  # contract-creation / some internal rows have empty `to`
        return NormalizedTx(
            txid=str(tx.get("hash", "")),
            timestamp=timestamp,
            inputs=(TxIO(address=tx.get("from"), amount=amount),),
            outputs=(TxIO(address=receiver, amount=amount),),
            chain=self.chain,
        )

    def _parse_tokentx(self, tx: dict[str, Any]) -> NormalizedTx:
        """Parse an ERC-20 ``tokentx`` row, recording the asset so it is never read as ETH.

        The row's ``value`` is in the token's base units; ``tokenDecimal`` scales it to a
        whole-token amount. The symbol and contract are carried on the ``NormalizedTx`` so
        the emitted Transaction entity states which asset moved.
        """
        decimals = self._int_or_none(tx.get("tokenDecimal"))
        raw = tx.get("value", "0")
        scale = Decimal(10) ** decimals if decimals else Decimal(1)
        amount = Decimal(int(raw)) / scale
        raw_ts = tx.get("timeStamp")
        timestamp = datetime.fromtimestamp(int(raw_ts), tz=UTC) if raw_ts is not None else None
        return NormalizedTx(
            txid=str(tx.get("hash", "")),
            timestamp=timestamp,
            inputs=(TxIO(address=tx.get("from"), amount=amount),),
            outputs=(TxIO(address=tx.get("to") or None, amount=amount),),
            chain=self.chain,
            asset=tx.get("tokenSymbol") or "TOKEN",
            asset_contract=tx.get("contractAddress"),
            asset_decimals=decimals,
        )

    @staticmethod
    def _int_or_none(value: Any) -> int | None:  # noqa: ANN401 (explorer field is str|None)
        try:
            return int(value) if value is not None else None
        except (TypeError, ValueError):
            return None
