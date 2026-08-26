"""Mixer/clustering analysis module (Layer 3): ``analysis.mixer``, probabilistic.

Consumes the crypto engine's output (Wallet/Transaction entities, FUNDED edges)
and adds the labelling the crypto engine (3.1) deliberately deferred: address
clustering (common-input-ownership and change-address heuristics) and mixer/tumbler
detection. Output is probabilistic (R4): every cluster, relationship, and finding
carries a confidence, a method description, and an explicit limitations note. It
creates no new chain data — it adds CLUSTERED_WITH relationships between existing,
still-separate nodes, and Findings. A label is metadata, not a conclusion. A
CoinJoin-signature transaction is deliberately EXCLUDED from common-input
clustering (a known-false edge is withheld and the exclusion logged), never
clustered-with-a-caveat.

Layer note: this module interprets the crypto entities it is *handed* (a
serialized subgraph). The case-graph read is a Layer 4 concern (Prompt 4.1) that
does not exist yet; when it does, this module consumes from it there, unchanged.
"""

from __future__ import annotations

from .clustering import (
    ClusterEdge,
    ClusterGroup,
    ClusteringResult,
    Heuristic,
    Suppression,
    change_clusters,
    common_input_clusters,
    is_coinjoin,
)
from .config import MixerConfig
from .detect import DetectionResult, MixerSignal, MixerSignalKind, detect_mixing
from .errors import GraphInputError, MixerAnalysisError
from .graph import AddressStats, CryptoSubgraph, TxRecord
from .module import MixerModule, build_bundle, build_module

__all__ = [
    "AddressStats",
    "ClusterEdge",
    "ClusterGroup",
    "ClusteringResult",
    "CryptoSubgraph",
    "DetectionResult",
    "GraphInputError",
    "Heuristic",
    "MixerAnalysisError",
    "MixerConfig",
    "MixerModule",
    "MixerSignal",
    "MixerSignalKind",
    "Suppression",
    "TxRecord",
    "build_bundle",
    "build_module",
    "change_clusters",
    "common_input_clusters",
    "detect_mixing",
    "is_coinjoin",
]
