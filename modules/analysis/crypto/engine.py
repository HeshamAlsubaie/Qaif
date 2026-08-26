"""The in-house multi-hop traversal engine — our own code, explainable in court.

This is a plain breadth-first walk of the transaction graph. Nothing about it is a
black box: given a set of seed addresses and a direction, it expands hop by hop,
and every edge it emits is exactly "address A appears on one side of transaction
C, address B on the other" — no external flow-tracing service, no opaque scoring,
no clustering. Two invariants make it safe to point at a busy address:

* **Hard depth cap.** Traversal never goes deeper than
  :meth:`CryptoTraceConfig.resolved_depth`; a request beyond the ceiling is clamped,
  not honoured. An unbounded trace is a self-inflicted DoS.
* **Breadth guard with recorded truncation.** At each node, at most ``breadth_cap``
  counterparties are expanded; if more exist, a :class:`Truncation` is recorded.
  A hidden branch is a forensic defect — the investigator must see it happened.

Address identity is delegated to an injected ``normalizer`` (the shared contract's
Wallet rule) so the same address correlates whether it is seen here, in the dark
web feed, or anywhere else.
"""

from __future__ import annotations

from collections import deque
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from datetime import datetime
from decimal import Decimal
from enum import StrEnum

from .datasource import NormalizedTx, WalletDataSource

ProgressReporter = Callable[[str, int], None]


class Direction(StrEnum):
    """Which way funds are followed from the seed."""

    FORWARD = "forward"  # where funds went (seed spent -> counterparties received)
    BACKWARD = "backward"  # where funds came from (seed received <- counterparties spent)
    BOTH = "both"


@dataclass(frozen=True)
class TraceNode:
    """A wallet address reached by the trace, at ``hop`` hops from the seed."""

    address: str
    hop: int
    timestamp: datetime | None


@dataclass(frozen=True)
class TraceEdge:
    """A directed funds-flow: ``source`` funded ``target`` in transaction ``txid``.

    ``amount`` is the counterparty leg's value (the received output for a forward
    hop, the spent input for a backward hop) in whole coin units. ``hop`` is the
    distance of the *target-of-expansion* end from the seed.
    """

    source: str
    target: str
    txid: str
    amount: Decimal
    timestamp: datetime | None
    hop: int
    direction: Direction


@dataclass(frozen=True)
class TraceTx:
    """A transaction that produced at least one edge, kept once per txid.

    ``asset`` (with ``asset_contract``/``asset_decimals``) is carried from the
    :class:`~modules.analysis.crypto.datasource.NormalizedTx` so the amount's unit is
    never ambiguous — ``None`` means the chain's native coin, a symbol means a token.
    """

    txid: str
    total_amount: Decimal
    timestamp: datetime | None
    input_addresses: tuple[str, ...]
    output_addresses: tuple[str, ...]
    chain: str
    hop: int
    asset: str | None = None
    asset_contract: str | None = None
    asset_decimals: int | None = None


@dataclass(frozen=True)
class Truncation:
    """Record that a node's counterparty expansion was capped (never silent)."""

    address: str
    hop: int
    direction: Direction
    counterparties_seen: int
    counterparties_expanded: int


@dataclass
class TraceResult:
    """Everything one trace produced. The module maps this to entities/relationships."""

    seeds: tuple[str, ...]
    chain: str
    direction: Direction
    max_depth: int
    nodes: list[TraceNode] = field(default_factory=list)
    edges: list[TraceEdge] = field(default_factory=list)
    transactions: list[TraceTx] = field(default_factory=list)
    truncations: list[Truncation] = field(default_factory=list)


@dataclass(frozen=True)
class _Counterparty:
    """An expansion candidate discovered at a node: who, via which tx, how much."""

    address: str
    txid: str
    amount: Decimal
    timestamp: datetime | None
    tx: NormalizedTx


class TraversalEngine:
    """Breadth-first, depth- and breadth-bounded walk of the transaction graph."""

    def __init__(
        self,
        source: WalletDataSource,
        normalizer: Callable[[str], str],
        breadth_cap: int,
        progress: ProgressReporter | None = None,
    ) -> None:
        self._source = source
        self._normalizer = normalizer
        self._breadth_cap = breadth_cap
        self._progress = progress

    def trace(self, seeds: Sequence[str], direction: Direction, max_depth: int) -> TraceResult:
        """Walk from *seeds* for at most *max_depth* hops in *direction*.

        *max_depth* is assumed already clamped by
        :meth:`CryptoTraceConfig.resolved_depth`; the engine still never expands a
        node at or beyond it, so the cap holds even if a caller passes a large value.
        """
        result = TraceResult(
            seeds=tuple(seeds), chain=self._source.chain, direction=direction, max_depth=max_depth
        )
        directions = (
            (Direction.FORWARD, Direction.BACKWARD) if direction is Direction.BOTH else (direction,)
        )
        visited: set[str] = set()
        nodes: dict[str, TraceNode] = {}
        seen_tx: set[str] = set()
        frontier: deque[tuple[str, int]] = deque()

        for seed in seeds:
            norm = self._normalizer(seed)
            if norm not in visited:
                visited.add(norm)
                nodes[norm] = TraceNode(address=seed, hop=0, timestamp=None)
                frontier.append((seed, 0))

        while frontier:
            address, hop = frontier.popleft()
            self._report(address, hop, max_depth)
            if hop >= max_depth:
                continue  # a node at the ceiling is a leaf — never expanded
            transactions = self._source.address_transactions(address)
            for one_direction in directions:
                self._expand(
                    address,
                    hop,
                    one_direction,
                    transactions,
                    result,
                    visited,
                    nodes,
                    seen_tx,
                    frontier,
                )

        result.nodes = list(nodes.values())
        return result

    def _expand(
        self,
        address: str,
        hop: int,
        direction: Direction,
        transactions: list[NormalizedTx],
        result: TraceResult,
        visited: set[str],
        nodes: dict[str, TraceNode],
        seen_tx: set[str],
        frontier: deque[tuple[str, int]],
    ) -> None:
        """Expand one node in one direction, honouring the breadth cap."""
        counterparties = self._counterparties(address, transactions, direction)
        if len(counterparties) > self._breadth_cap:
            result.truncations.append(
                Truncation(
                    address=address,
                    hop=hop,
                    direction=direction,
                    counterparties_seen=len(counterparties),
                    counterparties_expanded=self._breadth_cap,
                )
            )
            counterparties = counterparties[: self._breadth_cap]

        child_hop = hop + 1
        for candidate in counterparties:
            if direction is Direction.FORWARD:
                source, target = address, candidate.address
            else:
                source, target = candidate.address, address
            result.edges.append(
                TraceEdge(
                    source=source,
                    target=target,
                    txid=candidate.txid,
                    amount=candidate.amount,
                    timestamp=candidate.timestamp,
                    hop=child_hop,
                    direction=direction,
                )
            )
            if candidate.txid not in seen_tx:
                seen_tx.add(candidate.txid)
                result.transactions.append(self._to_trace_tx(candidate.tx, child_hop))
            norm_cp = self._normalizer(candidate.address)
            if norm_cp not in nodes:
                nodes[norm_cp] = TraceNode(
                    address=candidate.address, hop=child_hop, timestamp=candidate.timestamp
                )
            if norm_cp not in visited:
                visited.add(norm_cp)
                frontier.append((candidate.address, child_hop))

    def _counterparties(
        self, address: str, transactions: list[NormalizedTx], direction: Direction
    ) -> list[_Counterparty]:
        """The distinct counterparties of *address* across *transactions*.

        Forward: *address* is a spender (an input), so counterparties are the output
        addresses. Backward: *address* is a receiver (an output), so counterparties
        are the input addresses. Legs with no attributable address, and the node
        itself (change back to source), are skipped. De-duplicated on
        ``(normalized counterparty, txid)`` while preserving discovery order.
        """
        norm_self = self._normalizer(address)
        found: list[_Counterparty] = []
        seen: set[tuple[str, str]] = set()
        for tx in transactions:
            if direction is Direction.FORWARD:
                participates = any(
                    leg.address is not None and self._normalizer(leg.address) == norm_self
                    for leg in tx.inputs
                )
                legs = tx.outputs
            else:
                participates = any(
                    leg.address is not None and self._normalizer(leg.address) == norm_self
                    for leg in tx.outputs
                )
                legs = tx.inputs
            if not participates:
                continue
            for leg in legs:
                if leg.address is None:
                    continue
                norm_cp = self._normalizer(leg.address)
                if norm_cp == norm_self:
                    continue  # change / self-transfer, not an onward hop
                dedup = (norm_cp, tx.txid)
                if dedup in seen:
                    continue
                seen.add(dedup)
                found.append(
                    _Counterparty(
                        address=leg.address,
                        txid=tx.txid,
                        amount=leg.amount,
                        timestamp=tx.timestamp,
                        tx=tx,
                    )
                )
        return found

    @staticmethod
    def _to_trace_tx(tx: NormalizedTx, hop: int) -> TraceTx:
        return TraceTx(
            txid=tx.txid,
            total_amount=tx.total_output(),
            timestamp=tx.timestamp,
            input_addresses=tuple(leg.address for leg in tx.inputs if leg.address is not None),
            output_addresses=tuple(leg.address for leg in tx.outputs if leg.address is not None),
            chain=tx.chain,
            hop=hop,
            asset=tx.asset,
            asset_contract=tx.asset_contract,
            asset_decimals=tx.asset_decimals,
        )

    def _report(self, address: str, hop: int, max_depth: int) -> None:
        if self._progress is None:
            return
        percent = min(100, int((hop / max_depth) * 100)) if max_depth else 100
        self._progress(f"hop {hop}/{max_depth}: {address}", percent)
