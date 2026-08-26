"""The mixer/clustering analysis module — ``analysis.mixer``, probabilistic.

This module adds *interpretation* on top of the crypto engine's raw facts (3.1).
The crypto engine deliberately emits only what the chain proves — address A funded
address B in transaction C — and performs no clustering or labelling. This module
performs exactly that deferred labelling: address clustering (common-input and
change-address heuristics) and mixer/tumbler detection.

Everything it emits is an inference (R4). It creates **no new chain data**: it
reads the existing Wallet/Transaction/FUNDED subgraph the crypto engine placed in
the case, and adds only ``CLUSTERED_WITH`` relationships (between *existing*,
still-separate nodes) and probabilistic Findings. A label is metadata, not a
conclusion; an address alone does not prove identity; a hop through a service does
not implicate the service — so no cluster merges its wallets, and no mixer finding
is a bare "this is a mixer" claim.

If it needs a datum the crypto engine did not provide (e.g. per-output amounts for
the uniform-output signature), it *declares that dependency* as a surfaced
``ModuleError`` — it never silently re-fetches chain data.

Layer note (not missing functionality): this module currently interprets the
crypto entities/relationships it is *handed* — a serialized subgraph in the
verified copy — because the case-graph itself is a Layer 4 concern (Prompt 4.1)
that does not exist yet. That is deliberate and correct: when Prompt 4.1 builds the
graph, this module consumes from it there, unchanged. The input seam here (a
``build_bundle`` / ``CryptoSubgraph`` pair) is exactly the boundary that will be
fed by the graph, not a placeholder for it.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path

from core.contracts import (
    Entity,
    Evidence,
    Finding,
    ModuleError,
    ModuleResult,
    OutputType,
    Relationship,
    RelationshipType,
    validate_result,
)

from .clustering import (
    ClusterEdge,
    ClusterGroup,
    Heuristic,
    Suppression,
    change_clusters,
    common_input_clusters,
)
from .config import MixerConfig
from .detect import DetectionResult, MixerSignal, detect_mixing
from .graph import CryptoSubgraph

_MODULE_ID = "analysis.mixer"
_MODULE_VERSION = "1.0.0"
_OUTPUT_TYPE: OutputType = "probabilistic"

# Evidence types this module accepts: a serialized crypto SUBGRAPH of the case,
# not a raw evidence file. The crypto engine's own reference types ("crypto",
# "wallet-address", "txid") are for the raw trace and are deliberately NOT here —
# this module operates on a case that already has crypto entities.
_GRAPH_TYPES = frozenset(
    {
        "crypto-graph",
        "crypto-subgraph",
        "crypto-cluster-input",
        "case-crypto-graph",
    }
)

_CLUSTER_METHOD = {
    Heuristic.COMMON_INPUT_OWNERSHIP: (
        "common-input-ownership clustering: addresses co-spent as inputs of one transaction are "
        "inferred to share an owner. Applied over the case's existing Transaction entities; no "
        "chain data was re-fetched. Produces CLUSTERED_WITH edges between separate nodes, never a "
        "merge."
    ),
    Heuristic.CHANGE_ADDRESS: (
        "change-address detection: in a two-output spend, a single-use fresh output is inferred to "
        "be change returning to the input cluster. Behavioural and clearly probabilistic; applied "
        "over the case's existing Transaction entities, producing a CLUSTERED_WITH edge, never a "
        "merge."
    ),
}

_SUPPRESSION_METHOD = (
    "CoinJoin structural detection: a transaction with high fan-in AND fan-out (a many-to-many "
    "shape) matches the CoinJoin/mixing pattern, whose entire purpose is to make unrelated owners "
    "co-spend and thereby defeat common-input-ownership. When detected, this module WITHHOLDS the "
    "common-input CLUSTERED_WITH edge for that transaction rather than manufacturing a known-false "
    "inference, and logs the deliberate non-assertion — mirroring the IOC-extraction exclusion "
    "log. Computed from the transaction participants the crypto engine recorded; no chain data was "
    "re-fetched."
)

_SUPPRESSION_LIMITATIONS = (
    "The suppression is itself a heuristic call, not proof: the CoinJoin structural signature "
    "(high fan-in AND fan-out) can also match legitimate batching, consolidation, or a payment "
    "processor, so a suppressed transaction is not proven to be a CoinJoin — only that it has the "
    "shape common-input-ownership must not trust. Read this as 'common-input clustering was "
    "withheld here', NOT as 'these addresses are unrelated' (which is equally unproven). The "
    "underlying Wallet and Transaction facts are untouched and remain in the case."
)


class MixerModule:
    """Address clustering and mixer detection over the crypto subgraph (§4)."""

    module_id: str = _MODULE_ID
    module_version: str = _MODULE_VERSION
    output_type: OutputType = _OUTPUT_TYPE

    def __init__(self, config: MixerConfig) -> None:
        self._config = config

    def supports(self, evidence: Evidence) -> bool:
        """Gate on a serialized crypto-subgraph evidence type.

        Returns True only for a case that already carries crypto entities (a
        subgraph bundle), never for a raw evidence file — this module interprets
        the crypto engine's output, it does not ingest chain data.
        """
        return evidence.evidence_type.strip().lower() in _GRAPH_TYPES

    def analyze(self, evidence: Evidence, workdir: Path) -> ModuleResult:  # noqa: ARG002
        """Cluster addresses and detect mixing in the case's crypto subgraph.

        Reads the serialized subgraph from ``evidence.copy_path`` (the verified
        copy — R1; never the original, never a re-fetch), runs each enabled
        heuristic, and returns ``CLUSTERED_WITH`` relationships and probabilistic
        Findings. Emits no entities and no artifacts — it adds interpretation, not
        chain data. ``workdir`` is unused: nothing is derived to disk.
        """
        subgraph = CryptoSubgraph.from_bundle(evidence.copy_path)
        now = datetime.now(UTC)

        relationships: list[Relationship] = []
        findings: list[Finding] = []
        errors: list[ModuleError] = []

        if self._config.enable_common_input:
            result = common_input_clusters(subgraph, self._config)
            relationships.extend(self._edges_to_relationships(result.edges, subgraph))
            findings.extend(self._groups_to_findings(result.groups, evidence, now))
            findings.extend(self._suppressions_to_findings(result.suppressions, evidence, now))

        if self._config.enable_change_detection:
            result = change_clusters(subgraph, self._config)
            relationships.extend(self._edges_to_relationships(result.edges, subgraph))
            findings.extend(self._groups_to_findings(result.groups, evidence, now))

        if self._config.enable_mixer_detection:
            detection = detect_mixing(subgraph, self._config)
            findings.extend(self._signals_to_findings(detection.signals, evidence, now))
            errors.extend(self._detection_dependencies(detection))

        errors.extend(self._coverage_dependency(subgraph))

        module_result = ModuleResult(
            output_type=self.output_type,
            entities=[],  # emits NO new chain entities — only edges + findings
            relationships=relationships,
            findings=findings,
            errors=errors,
        )
        validate_result(self.output_type, module_result)  # probabilistic => confidence (R4)
        return module_result

    # -- mapping to the case graph -------------------------------------------

    def _edges_to_relationships(
        self, edges: tuple[ClusterEdge, ...], subgraph: CryptoSubgraph
    ) -> list[Relationship]:
        """Map clustering edges to CLUSTERED_WITH relationships between existing nodes.

        Source and target are the *existing* Wallet entities from the subgraph, so
        the original addresses stay separate and independently visible — the
        inference is an edge, never a merge. Each edge cites the transaction it was
        drawn from as its provenance (a relationship with no evidence is rejected by
        the contract).
        """
        by_txid = {tx.txid: tx for tx in subgraph.transactions}
        relationships: list[Relationship] = []
        for edge in edges:
            tx = by_txid[edge.txid]
            relationships.append(
                Relationship.model_validate(
                    {
                        "source": subgraph.wallet(edge.source),
                        "target": subgraph.wallet(edge.target),
                        "relationship_type": RelationshipType.CLUSTERED_WITH,
                        "timestamp": tx.timestamp,
                        "timestamp_original_tz": tx.original_tz,
                        "confidence": edge.confidence,
                        "source_module": self.module_id,
                        "evidence_id": edge.txid,
                    }
                )
            )
        return relationships

    def _groups_to_findings(
        self, groups: tuple[ClusterGroup, ...], evidence: Evidence, when: datetime
    ) -> list[Finding]:
        findings: list[Finding] = []
        for group in groups:
            members = ", ".join(group.members)
            summary = (
                f"Address cluster ({group.heuristic.value}): {len(group.members)} address(es) "
                f"inferred co-owned — {members}. Probabilistic inference drawn from "
                f"{len(group.txids)} transaction(s); the addresses remain separate, independently "
                f"visible nodes and this inference is overturnable. Not confirmed evidence."
            )
            findings.append(
                self._finding(
                    summary=summary,
                    evidence=evidence,
                    when=when,
                    confidence=group.confidence,
                    method=_CLUSTER_METHOD[group.heuristic],
                    limitations=group.limitations,
                )
            )
        return findings

    def _suppressions_to_findings(
        self, suppressions: tuple[Suppression, ...], evidence: Evidence, when: datetime
    ) -> list[Finding]:
        """Record each deliberate common-input suppression as a Finding.

        A CoinJoin-signature transaction is excluded from common-input clustering
        because an edge there would be known-false. The exclusion is not silent — it
        is logged here, so an investigator sees what the tool deliberately did NOT
        assert (the same discipline as the IOC-extraction exclusion log).
        """
        findings: list[Finding] = []
        for suppression in suppressions:
            summary = (
                f"CoinJoin-pattern transaction {suppression.txid} detected "
                f"({suppression.fan_in} input node(s), {suppression.fan_out} output node(s), "
                f"many-to-many): common-input-ownership clustering was DELIBERATELY SUPPRESSED "
                f"for it. No CLUSTERED_WITH edge was asserted among its {len(suppression.members)} "
                f"inputs — a CoinJoin exists specifically to defeat common-input clustering, so "
                f"such an edge would be a known-false inference, not a weak one. This records what "
                f"was deliberately NOT asserted. Not confirmed evidence."
            )
            findings.append(
                self._finding(
                    summary=summary,
                    evidence=evidence,
                    when=when,
                    # Confidence that the transaction is CoinJoin-shaped (the same
                    # structural signal the mixer detector scores), which is what
                    # justifies withholding the edge.
                    confidence=self._config.mixer_confidence,
                    method=_SUPPRESSION_METHOD,
                    limitations=_SUPPRESSION_LIMITATIONS,
                )
            )
        return findings

    def _signals_to_findings(
        self, signals: tuple[MixerSignal, ...], evidence: Evidence, when: datetime
    ) -> list[Finding]:
        findings: list[Finding] = []
        for signal in signals:
            summary = (
                f"Possible mixing activity ({signal.kind.value}) in transaction {signal.txid}. "
                f"This is a probabilistic signal, not a determination that any address is a mixer "
                f"or that any service is a party to the case. Not confirmed evidence."
            )
            findings.append(
                self._finding(
                    summary=summary,
                    evidence=evidence,
                    when=when,
                    confidence=signal.confidence,
                    method=signal.method_description,
                    limitations=signal.limitations,
                )
            )
        return findings

    def _detection_dependencies(self, detection: DetectionResult) -> list[ModuleError]:
        """Surface a declared dependency when an amount-based signal was undeterminable."""
        if not detection.amounts_unavailable:
            return []
        return [
            ModuleError(
                message=(
                    "uniform-output-amount detection was skipped: the crypto engine's Transaction "
                    "entities do not carry per-output amounts. This is a declared dependency, "
                    "not a silent skip — supplying 'output_amounts' on Transaction entities "
                    "enables the stronger uniform-output mixer signature."
                ),
                module_id=self.module_id,
                detail="required datum: Transaction.attributes['output_amounts']",
            )
        ]

    def _coverage_dependency(self, subgraph: CryptoSubgraph) -> list[ModuleError]:
        """Surface a declared dependency for transaction participants lacking a node."""
        unresolved = subgraph.unresolved_addresses
        if not unresolved:
            return []
        return [
            ModuleError(
                message=(
                    f"{len(unresolved)} transaction participant address(es) were named in the "
                    f"subgraph's transactions but have no Wallet node, so they were not clustered. "
                    f"This is a declared dependency on the crypto engine's node coverage, not a "
                    f"silent omission; supplying Wallet nodes for all participants would extend "
                    f"clustering."
                ),
                module_id=self.module_id,
                detail="unresolved participants: " + ", ".join(sorted(unresolved)),
            )
        ]

    def _finding(
        self,
        *,
        summary: str,
        evidence: Evidence,
        when: datetime,
        confidence: float,
        method: str,
        limitations: str,
    ) -> Finding:
        return Finding.model_validate(
            {
                "summary": summary,
                "timestamp": when,
                "evidence_id": evidence.evidence_id,
                "module_id": self.module_id,
                "output_type": "probabilistic",
                "confidence": confidence,
                "method_description": method,
                "limitations": limitations,
            }
        )


def build_bundle(entities: list[Entity], relationships: list[Relationship]) -> str:
    """Serialize a crypto subgraph to the bundle JSON this module reads.

    The orchestrator uses this to materialize a case's crypto Wallet/Transaction
    entities and FUNDED edges into the verified copy handed to the module. Exposed
    so the serialization format has a single, tested definition rather than being
    re-implemented at each call site.
    """
    return json.dumps(
        {
            "entities": [entity.model_dump(mode="json") for entity in entities],
            "relationships": [rel.model_dump(mode="json") for rel in relationships],
        }
    )


def build_module() -> MixerModule:
    """Zero-argument factory for registry discovery (entry point ``qaif.modules``)."""
    return MixerModule(MixerConfig.from_env())
