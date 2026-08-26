"""Address-clustering heuristics — each labelled, scored, and limitation-bearing.

Two heuristics, each individually toggleable and each carrying its own explicit
limitations note (a label is metadata, not a conclusion):

* **common-input-ownership** — the classic heuristic: the inputs co-spent in one
  transaction are *likely* one owner. Its well-known defeater is CoinJoin, whose
  entire purpose is to make *unrelated* owners co-spend and so break exactly this
  inference. A CoinJoin-signature transaction is therefore not clustered with a
  caveat — it is **deliberately excluded** from this heuristic and the exclusion
  is recorded (see :class:`Suppression`). A ``CLUSTERED_WITH`` edge drawn from a
  CoinJoin is not a weak inference; it is a *known-false* one, manufactured by the
  very technique the transaction used. Suppressing it and recording *why* is the
  honest forensic outcome — the same principle as the IOC-extraction exclusion log:
  the tool must show what it deliberately did NOT assert.
* **change-address detection** — behavioural and clearly weaker: in a two-output
  spend, a single-use fresh output is *likely* change returning to the sender.

Neither heuristic ever merges Wallet entities. Each produces :class:`ClusterEdge`
records (a directed ``CLUSTERED_WITH`` between two *existing* nodes) grounded in the
specific transaction that links them, plus :class:`ClusterGroup` summaries (the
connected components) for human-readable findings. The endpoints stay separate,
independently visible nodes so the inference is overturnable — a destroyed
distinction cannot be recovered in court.

Everything here operates on normalized address strings and returns plain records;
the mapping to contract entities/relationships lives in :mod:`.module`.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum

from .config import MixerConfig
from .graph import CryptoSubgraph, TxRecord


class Heuristic(StrEnum):
    """Which clustering heuristic produced an inference (recorded on every output)."""

    COMMON_INPUT_OWNERSHIP = "common-input-ownership"
    CHANGE_ADDRESS = "change-address-detection"


# The common-input limitations note states its CoinJoin defeater AND that
# CoinJoin-signature transactions are detected and excluded from this heuristic
# rather than clustered — so a cluster reported here was NOT drawn from one.
_COMMON_INPUT_LIMITATIONS = (
    "common-input-ownership is a heuristic, not proof: it assumes the inputs co-spent in a "
    "transaction share one owner. Its known defeater is CoinJoin (and any coordinated multi-owner "
    "spend), which exists specifically to break this inference; transactions with a CoinJoin "
    "structural signature are detected and DELIBERATELY EXCLUDED from this clustering (recorded "
    "separately as a suppression), so no cluster here was drawn from one — though a coordinated "
    "spend below the detection threshold could still slip through. The cluster is an overturnable "
    "inference between separate, still-independent addresses; it does not merge them and does not "
    "prove they belong to one person or service."
)

_CHANGE_LIMITATIONS = (
    "change-address detection is a behavioural heuristic, not proof: it infers that a two-output "
    "spend's single-use fresh output is change returning to the sender's cluster. It is defeated "
    "by wallets that use a fresh address for every recipient, by self-payments, by consolidation "
    "and batching, and by payment processors — a fresh output can equally be the payee's new "
    "receiving address. The inference links separate, still-independent addresses and is "
    "overturnable; it does not merge them."
)


@dataclass(frozen=True)
class ClusterEdge:
    """One ``CLUSTERED_WITH`` inference between two existing nodes, grounded in a tx.

    ``source`` and ``target`` are normalized addresses of *existing Wallet nodes*.
    ``txid`` is the transaction the inference is drawn from (the edge's provenance).
    """

    source: str
    target: str
    txid: str
    confidence: float
    heuristic: Heuristic


@dataclass(frozen=True)
class ClusterGroup:
    """A connected component of one heuristic's edges — a human-readable cluster.

    Carries the heuristic that produced it, its confidence (the weakest edge — a
    cluster is only as strong as its loosest link), a non-empty limitations note,
    and the transactions that contributed.
    """

    members: tuple[str, ...]
    heuristic: Heuristic
    confidence: float
    limitations: str
    txids: tuple[str, ...]


@dataclass(frozen=True)
class Suppression:
    """A transaction where common-input clustering was DELIBERATELY not applied.

    Records a CoinJoin-signature transaction for which no ``CLUSTERED_WITH`` edge
    was asserted — a known-false inference withheld on purpose, and the fact of the
    withholding logged so an investigator sees what the tool did not assert.
    ``members`` are the input addresses that would have been (falsely) clustered.
    """

    txid: str
    fan_in: int
    fan_out: int
    members: tuple[str, ...]


@dataclass(frozen=True)
class ClusteringResult:
    """All clustering output: grounded edges, cluster summaries, and suppressions."""

    edges: tuple[ClusterEdge, ...]
    groups: tuple[ClusterGroup, ...]
    suppressions: tuple[Suppression, ...] = ()


def is_coinjoin(tx: TxRecord, config: MixerConfig) -> bool:
    """Whether *tx* has a CoinJoin/mixing structural signature (many-to-many).

    Defined purely on structure — high fan-in AND high fan-out over wallet nodes —
    because that is computable from what the crypto engine provides. A CoinJoin is
    the canonical counter-example to common-input-ownership, so this gate is what
    lets the clusterer *exclude* such a transaction rather than draw a known-false
    edge from it.
    """
    return (
        len(tx.inputs) >= config.coinjoin_min_inputs
        and len(tx.outputs) >= config.coinjoin_min_outputs
    )


class _UnionFind:
    """Minimal union-find over strings, for building connected components."""

    def __init__(self) -> None:
        self._parent: dict[str, str] = {}

    def add(self, item: str) -> None:
        self._parent.setdefault(item, item)

    def find(self, item: str) -> str:
        root = item
        while self._parent[root] != root:
            root = self._parent[root]
        # Path compression, iterative (no recursion depth risk on long chains).
        while self._parent[item] != root:
            self._parent[item], item = root, self._parent[item]
        return root

    def union(self, left: str, right: str) -> None:
        self.add(left)
        self.add(right)
        left_root, right_root = self.find(left), self.find(right)
        if left_root != right_root:
            # Deterministic: the lexicographically smaller root wins.
            low, high = sorted((left_root, right_root))
            self._parent[high] = low

    def components(self) -> list[list[str]]:
        groups: dict[str, list[str]] = {}
        for item in self._parent:
            groups.setdefault(self.find(item), []).append(item)
        return [sorted(members) for members in groups.values()]


def common_input_clusters(subgraph: CryptoSubgraph, config: MixerConfig) -> ClusteringResult:
    """Cluster addresses co-spent as inputs of a transaction (common-input-ownership).

    For each transaction with two or more input *nodes*, emits ``CLUSTERED_WITH``
    edges as a star from the lexicographically smallest input to each other input,
    each grounded in that txid (so every edge cites a real transaction). A
    CoinJoin-signature transaction is **excluded entirely**: no edge is drawn from
    it — such an edge would be a known-false inference, manufactured by the exact
    technique the transaction used — and the deliberate exclusion is recorded as a
    :class:`Suppression`. Deterministic and idempotent: inputs are sorted and
    identical edges de-duplicated.
    """
    edges: list[ClusterEdge] = []
    edge_keys: set[tuple[str, str, str]] = set()
    union = _UnionFind()
    suppressions: list[Suppression] = []
    confidence = config.common_input_confidence

    for tx in subgraph.transactions:
        members = sorted(set(tx.inputs))
        if len(members) < 2:
            continue
        if is_coinjoin(tx, config):
            # CoinJoin exists specifically to defeat common-input clustering, so an
            # edge here is KNOWN-FALSE, not weak. Withhold it and record why — the
            # honest outcome, mirroring the IOC-extraction exclusion log.
            suppressions.append(
                Suppression(
                    txid=tx.txid,
                    fan_in=len(tx.inputs),
                    fan_out=len(tx.outputs),
                    members=tuple(members),
                )
            )
            continue
        representative = members[0]
        for member in members:
            union.union(representative, member)
        for target in members[1:]:
            key = (representative, target, tx.txid)
            if key in edge_keys:
                continue
            edge_keys.add(key)
            edges.append(
                ClusterEdge(
                    source=representative,
                    target=target,
                    txid=tx.txid,
                    confidence=confidence,
                    heuristic=Heuristic.COMMON_INPUT_OWNERSHIP,
                )
            )

    groups = _build_groups(
        union, edges, Heuristic.COMMON_INPUT_OWNERSHIP, _COMMON_INPUT_LIMITATIONS
    )
    return ClusteringResult(
        edges=tuple(edges), groups=tuple(groups), suppressions=tuple(suppressions)
    )


def change_clusters(subgraph: CryptoSubgraph, config: MixerConfig) -> ClusteringResult:
    """Link a two-output spend's single-use fresh output to its input cluster (change).

    A qualifying transaction has one or more input nodes and exactly two output
    nodes, is not itself CoinJoin-shaped, and has exactly one output that is a
    single-use fresh address while the other is reused — the fresh one is inferred
    to be change and linked (``CLUSTERED_WITH``) to the smallest input node, grounded
    in that txid. Deterministic; ambiguous shapes (both fresh, both reused, or the
    change candidate is itself an input) produce no inference.
    """
    edges: list[ClusterEdge] = []
    edge_keys: set[tuple[str, str, str]] = set()
    union = _UnionFind()
    stats = subgraph.stats

    for tx in subgraph.transactions:
        if not tx.inputs or len(set(tx.outputs)) != 2:
            continue
        if is_coinjoin(tx, config):
            continue
        outputs = sorted(set(tx.outputs))
        input_set = set(tx.inputs)
        candidates = [
            address
            for address in outputs
            if address not in input_set and stats.output_only_once(address)
        ]
        others = [address for address in outputs if address not in candidates]
        # Exactly one fresh single-use output, and the other output is reused: the
        # canonical payment+change shape. Anything else is too ambiguous to call.
        if len(candidates) != 1 or len(others) != 1 or not stats.is_reused(others[0]):
            continue
        change = candidates[0]
        representative = sorted(input_set)[0]
        union.union(representative, change)
        key = (representative, change, tx.txid)
        if key in edge_keys:
            continue
        edge_keys.add(key)
        edges.append(
            ClusterEdge(
                source=representative,
                target=change,
                txid=tx.txid,
                confidence=config.change_confidence,
                heuristic=Heuristic.CHANGE_ADDRESS,
            )
        )

    groups = _build_groups(union, edges, Heuristic.CHANGE_ADDRESS, _CHANGE_LIMITATIONS)
    return ClusteringResult(edges=tuple(edges), groups=tuple(groups))


def _build_groups(
    union: _UnionFind,
    edges: list[ClusterEdge],
    heuristic: Heuristic,
    limitations: str,
) -> list[ClusterGroup]:
    """Fold edges into connected components, each a limitation-bearing cluster."""
    if not edges:
        return []
    confidences: dict[str, list[float]] = {}
    txids: dict[str, set[str]] = {}
    for edge in edges:
        root = union.find(edge.source)
        confidences.setdefault(root, []).append(edge.confidence)
        txids.setdefault(root, set()).add(edge.txid)
    groups: list[ClusterGroup] = []
    for members in union.components():
        if len(members) < 2:
            continue
        root = union.find(members[0])
        groups.append(
            ClusterGroup(
                members=tuple(members),
                heuristic=heuristic,
                # Weakest edge in the component — a cluster is only as strong as its
                # loosest link.
                confidence=min(confidences.get(root, [0.0])),
                limitations=limitations,
                txids=tuple(sorted(txids.get(root, set()))),
            )
        )
    # Deterministic ordering by first member.
    return sorted(groups, key=lambda group: group.members[0])
