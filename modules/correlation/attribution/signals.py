"""Signal extraction + independence + convergence — the explainable core of attribution.

Four evidence-grounded, individually-explainable signals that two entities relate:

* **shared_entity** — both are connected (via graph relationships) to a common STRONG-identity
  entity (same wallet/hash/IP). The strongest structural signal.
* **same_as_proximity** — the two are linked by 4.1's probabilistic ``SAME_AS`` (a weak-identity
  name match). Already probabilistic, so a weak signal.
* **co_occurrence** — both reference the same evidence (custody unit).
* **timeline_proximity** — their events co-occur in 4.2's timeline (tie / precision-overlap /
  clock-skew). CO-OCCURRENCE only — never used to infer a sequence.

INDEPENDENCE (the anti-double-counting rule): each signal carries a ``grounding`` set of stable
fact tokens (the concrete facts it rests on — a shared node key, an evidence id, a name, a
co-occurrence). Signals whose grounding sets intersect rest on the SAME underlying fact and are one
signal, not several. The independent-signal count is the number of connected components over
"shares a grounding token", so e.g. a shared wallet and "co-occur in that wallet's evidence" —
which are the same fact seen twice — count ONCE. Confidence rises only with independent signals.
"""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Iterable

from .config import AttributionConfig
from .models import (
    SIGNAL_CO_OCCURRENCE,
    SIGNAL_SAME_AS,
    SIGNAL_SHARED_ENTITY,
    SIGNAL_TIMELINE_PROXIMITY,
    GraphEdgeView,
    GraphView,
    Signal,
    TimelineView,
)

# A pair of node keys, always stored order-independent (sorted) so (a, b) == (b, a).
Pair = tuple[str, str]

_SAME_AS = "SAME_AS"
_CORRELATION_KIND = "correlation"


def _pair(a: str, b: str) -> Pair:
    return (a, b) if a <= b else (b, a)


def _structural_edges(view: GraphView) -> tuple[GraphEdgeView, ...]:
    """Projected relationship edges (NOT SAME_AS, NOT prior correlation edges)."""
    return tuple(e for e in view.edges if e.rel_type != _SAME_AS and e.kind != _CORRELATION_KIND)


def collect_signals(
    graph: GraphView, timeline: TimelineView, config: AttributionConfig
) -> dict[Pair, list[Signal]]:
    """Collect every signal for every candidate pair, keyed by the (sorted) node-key pair."""
    signals: dict[Pair, list[Signal]] = defaultdict(list)
    _add(signals, _shared_entity_signals(graph))
    _add(signals, _same_as_signals(graph))
    _add(signals, _co_occurrence_signals(graph, config))
    _add(signals, _timeline_signals(graph, timeline))
    return signals


def _add(into: dict[Pair, list[Signal]], produced: Iterable[tuple[Pair, Signal]]) -> None:
    for pair, signal in produced:
        into[pair].append(signal)


# -- shared strong-identity entity (strongest structural signal) ------------


def _shared_entity_signals(graph: GraphView) -> list[tuple[Pair, Signal]]:
    node_by_key = {n.key: n for n in graph.nodes}
    # For each strong node: its neighbours (via structural edges) + the evidence of each link.
    neighbours: dict[str, dict[str, frozenset[str]]] = defaultdict(dict)
    for edge in _structural_edges(graph):
        for hub_key, other_key in (
            (edge.source_key, edge.target_key),
            (edge.target_key, edge.source_key),
        ):
            hub = node_by_key.get(hub_key)
            if hub is None or hub.identity_class != "strong" or other_key == hub_key:
                continue
            token = frozenset(
                {f"evidence:{edge.evidence_id}"} if edge.evidence_id is not None else ()
            )
            existing = neighbours[hub_key].get(other_key, frozenset())
            neighbours[hub_key][other_key] = existing | token

    out: list[tuple[Pair, Signal]] = []
    for hub_key, adjacency in neighbours.items():
        hub = node_by_key[hub_key]
        keys = sorted(adjacency)
        for i in range(len(keys)):
            for j in range(i + 1, len(keys)):
                x, y = keys[i], keys[j]
                # Grounding: the shared node itself + the evidence behind BOTH connecting edges.
                grounding = frozenset({f"node:{hub_key}"}) | adjacency[x] | adjacency[y]
                out.append(
                    (
                        _pair(x, y),
                        Signal(
                            kind=SIGNAL_SHARED_ENTITY,
                            description=(
                                f"both linked to the shared strong-identity {hub.entity_type} "
                                f"'{hub.value}'"
                            ),
                            facts=(
                                f"shared node {hub_key} ({hub.entity_type} {hub.value})",
                                f"{node_by_key[x].value} -> {hub.value}",
                                f"{node_by_key[y].value} -> {hub.value}",
                            ),
                            grounding=grounding,
                        ),
                    )
                )
    return out


# -- SAME_AS proximity (weak-identity name match, already probabilistic) ----


def _same_as_signals(graph: GraphView) -> list[tuple[Pair, Signal]]:
    node_by_key = {n.key: n for n in graph.nodes}
    out: list[tuple[Pair, Signal]] = []
    for edge in graph.edges:
        if edge.rel_type != _SAME_AS:
            continue
        source = node_by_key.get(edge.source_key)
        norm = source.normalized_value if source is not None else edge.source_key
        out.append(
            (
                _pair(edge.source_key, edge.target_key),
                Signal(
                    kind=SIGNAL_SAME_AS,
                    description="linked by a probabilistic SAME_AS (weak-identity name match)",
                    facts=(f"SAME_AS edge {edge.edge_key}", f"shared name '{norm}'"),
                    # Grounding on the name + the specific SAME_AS edge: distinct from a shared
                    # strong entity or a shared evidence, so it converges with them independently.
                    grounding=frozenset({f"same_as:{edge.edge_key}", f"name:{norm}"}),
                ),
            )
        )
    return out


# -- co-occurrence in the same evidence (custody unit) ----------------------


def _co_occurrence_signals(
    graph: GraphView, config: AttributionConfig
) -> list[tuple[Pair, Signal]]:
    by_evidence: dict[int, list[str]] = defaultdict(list)
    for node in graph.nodes:
        for evidence_id in node.evidence_ids:
            by_evidence[evidence_id].append(node.key)
    out: list[tuple[Pair, Signal]] = []
    for evidence_id, keys in by_evidence.items():
        unique = sorted(set(keys))
        # Hub suppression: a single evidence referenced by too many nodes is not a meaningful
        # co-occurrence — do not fabricate a clique of pairwise signals from it.
        if len(unique) < 2 or len(unique) > config.max_cooccurrence_group:
            continue
        for i in range(len(unique)):
            for j in range(i + 1, len(unique)):
                out.append(
                    (
                        _pair(unique[i], unique[j]),
                        Signal(
                            kind=SIGNAL_CO_OCCURRENCE,
                            description=f"both reference the same evidence #{evidence_id}",
                            facts=(f"both linked to evidence {evidence_id} (shared custody unit)",),
                            # SAME token a shared-entity link carries when its edge cites this
                            # evidence -> they collapse to one fact (no double-count).
                            grounding=frozenset({f"evidence:{evidence_id}"}),
                        ),
                    )
                )
    return out


# -- timeline proximity (co-occurrence, NEVER sequence) ---------------------


def _timeline_signals(graph: GraphView, timeline: TimelineView) -> list[tuple[Pair, Signal]]:
    key_by_pg_id: dict[int, str] = {}
    for node in graph.nodes:
        for pg_id in node.pg_entity_ids:
            key_by_pg_id[pg_id] = node.key
    # relationship row id -> evidence id, so a timeline signal grounded on a relationship event
    # collapses with a shared-entity/co-occurrence signal resting on the same evidence.
    evidence_by_rel: dict[int, int] = {
        e.pg_relationship_id: e.evidence_id
        for e in graph.edges
        if e.pg_relationship_id is not None and e.evidence_id is not None
    }
    event_by_key = {ev.event_key: ev for ev in timeline.events}

    out: list[tuple[Pair, Signal]] = []
    for cooc in timeline.cooccurrences:
        if len(cooc.event_keys) != 2:
            continue
        a = event_by_key.get(cooc.event_keys[0])
        b = event_by_key.get(cooc.event_keys[1])
        if a is None or b is None:
            continue
        evidence_tokens = frozenset(
            f"evidence:{evidence_by_rel[ev.source_row_id]}"
            for ev in (a, b)
            if ev.event_kind == "relationship" and ev.source_row_id in evidence_by_rel
        )
        cooccur_token = "cooccur:" + "|".join(sorted(cooc.event_keys))
        for x_pg in a.entity_ids:
            for y_pg in b.entity_ids:
                kx, ky = key_by_pg_id.get(x_pg), key_by_pg_id.get(y_pg)
                if kx is None or ky is None or kx == ky:
                    continue
                out.append(
                    (
                        _pair(kx, ky),
                        Signal(
                            kind=SIGNAL_TIMELINE_PROXIMITY,
                            description=(
                                f"their events co-occur in the timeline ({cooc.kind}); "
                                f"CO-OCCURRENCE only — order is indeterminate, no sequence inferred"
                            ),
                            facts=(
                                f"events {a.event_key} and {b.event_key} co-occur ({cooc.kind})",
                                "indeterminate order — used as co-occurrence, not sequence",
                            ),
                            grounding=frozenset({cooccur_token}) | evidence_tokens,
                        ),
                    )
                )
    return out


# -- independence + convergence ---------------------------------------------


def independent_signal_count(signals: list[Signal]) -> int:
    """Count INDEPENDENT signals: connected components over "shares a grounding fact token".

    Signals resting on the same underlying fact (intersecting grounding sets) are one signal.
    Empty grounding is treated as its own island (a signal with no shared fact is independent).
    """
    n = len(signals)
    if n == 0:
        return 0
    parent = list(range(n))

    def find(i: int) -> int:
        while parent[i] != i:
            parent[i] = parent[parent[i]]
            i = parent[i]
        return i

    def union(i: int, j: int) -> None:
        parent[find(i)] = find(j)

    # Union any two signals that share at least one grounding token.
    token_to_first: dict[str, int] = {}
    for idx, signal in enumerate(signals):
        for token in signal.grounding:
            if token in token_to_first:
                union(idx, token_to_first[token])
            else:
                token_to_first[token] = idx
    return len({find(i) for i in range(n)})
