"""The darkweb ingestion module — passive, feeds-only, probabilistic.

``module_id = "ingestion.darkweb"``, ``output_type = "probabilistic"``. The
highest-legal-sensitivity module in the project. Every constraint below is
enforced in code, not merely documented:

1. **No interaction.** The only network capability is reading feeds (see
   :mod:`.client`). There is no post/submit/upload path to disable.
2. **Never download or store victim data.** The module records only *metadata*
   (group, victim org, disclosure date, claimed-data description, source feed
   URL) and emits NO artifacts. It holds no evidence-store/DB client, so there is
   no path to write leaked-content bytes anywhere. LeakedCredential is a COUNT
   reference, never content.
3. **No direct onion access.** If the config asks for it, ``__init__`` RAISES
   (feeds-only build); it never silently falls back or quietly enables it.
4. **Network isolation.** Feed access goes through a dedicated, allowlisted egress
   that is not, and cannot be built from, the evidence store's client.
6. **Probabilistic (R4).** A group's leak-site claim is a self-reported assertion,
   not proven evidence: every entity, relationship, and finding carries a
   confidence and lands in the probabilistic tables, with method_description and
   limitations spelling out why it may be wrong.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from core.contracts import (
    Entity,
    EntityType,
    Evidence,
    Finding,
    ModuleResult,
    OutputType,
    Relationship,
    RelationshipType,
    normalize_value,
    validate_result,
)

from .client import DarkwebFeedClient, FeedClient
from .config import DarkwebConfig
from .errors import DirectAccessNotAuthorizedError
from .feeds import LeakClaim, parse_recent_victims

_MODULE_ID = "ingestion.darkweb"
_MODULE_VERSION = "1.0.0"
_OUTPUT_TYPE: OutputType = "probabilistic"

# Evidence/reference types this module accepts (constraint 7).
_FEED_TYPES = frozenset(
    {"darkweb-feed", "darkweb", "leak-feed", "ransomware-feed", "darkweb-reference"}
)

_METHOD = (
    "Derived from an aggregated ransomware leak-site feed (ransomware.live-style), "
    "which republishes the threat group's own leak-site post as structured metadata."
)
_LIMITATIONS = (
    "Restates the attacker's self-reported claim, which is unverifiable and may be "
    "false, exaggerated, recycled, or fabricated for extortion leverage. Presence in "
    "the feed is not proof a breach occurred or that any named data is authentic."
)


@dataclass
class _ProbabilisticGraph:
    """Deduped probabilistic entities + relationships; every item carries confidence."""

    module_id: str
    evidence_id: str
    when: datetime
    confidence: float
    _obs: dict[tuple[str, str], tuple[EntityType, str, dict[str, Any]]] = field(
        default_factory=dict
    )
    _order: list[tuple[str, str]] = field(default_factory=list)
    _rels: list[tuple[RelationshipType, tuple[str, str], tuple[str, str]]] = field(
        default_factory=list
    )

    def entity(self, entity_type: EntityType, value: str, **attributes: object) -> tuple[str, str]:
        key = (entity_type.value, normalize_value(entity_type, value))
        if key not in self._obs:
            self._obs[key] = (entity_type, value, dict(attributes))
            self._order.append(key)
        return key

    def relate(
        self, rel_type: RelationshipType, source: tuple[str, str], target: tuple[str, str]
    ) -> None:
        edge = (rel_type, source, target)
        if edge not in self._rels:
            self._rels.append(edge)

    def build(self) -> tuple[list[Entity], list[Relationship]]:
        by_key: dict[tuple[str, str], Entity] = {}
        entities: list[Entity] = []
        for key in self._order:
            entity_type, value, attributes = self._obs[key]
            entity = Entity.model_validate(
                {
                    "entity_type": entity_type,
                    "value": value,
                    "first_seen": self.when,
                    "last_seen": self.when,
                    "source_module": self.module_id,
                    "confidence": self.confidence,
                    "attributes": attributes,
                }
            )
            by_key[key] = entity
            entities.append(entity)
        relationships = [
            Relationship.model_validate(
                {
                    "source": by_key[source],
                    "target": by_key[target],
                    "relationship_type": rel_type,
                    "timestamp": self.when,
                    "confidence": self.confidence,
                    "source_module": self.module_id,
                    "evidence_id": self.evidence_id,
                }
            )
            for rel_type, source, target in self._rels
        ]
        return entities, relationships


class DarkwebModule:
    """Passive, feeds-only darkweb collection — probabilistic indicators (§4)."""

    module_id: str = _MODULE_ID
    module_version: str = _MODULE_VERSION
    output_type: OutputType = _OUTPUT_TYPE

    def __init__(self, config: DarkwebConfig, feed_client: FeedClient | None = None) -> None:
        if config.direct_onion_access:
            raise DirectAccessNotAuthorizedError(
                "direct onion access requires a per-case legal-authorization flag naming the "
                "authorizing party; this build ships feeds-only and does not implement direct "
                "onion access. Refusing to run."
            )
        self._config = config
        # A dedicated, allowlisted read-only egress. NO evidence-store/DB client is
        # held: the module structurally cannot write leaked content anywhere.
        self._client: FeedClient = feed_client or DarkwebFeedClient(
            config.allowed_hosts, config.timeout_seconds, config.api_key
        )

    def supports(self, evidence: Evidence) -> bool:
        """Gate on the darkweb-feed evidence/reference type (constraint 7)."""
        return evidence.evidence_type.strip().lower() in _FEED_TYPES

    def analyze(self, evidence: Evidence, workdir: Path) -> ModuleResult:
        """Read the leak feed and emit probabilistic indicators — metadata only.

        Emits VictimOrg/Alias/OnionAddress/Wallet/LeakedCredential entities (each
        with a confidence), an Alias(group)→CLAIMED→VictimOrg edge (the group's
        self-reported claim, not attribution), and a probabilistic Finding per
        claim. Emits NO artifacts and never fetches leaked content.
        """
        query = self._read_query(evidence)
        url = f"{self._config.feed_base_url.rstrip('/')}/v2/recentvictims"
        payload = self._client.get_json(url)  # read-only; metadata JSON only
        claims = [c for c in parse_recent_victims(payload, url) if self._matches(c, query)]

        now = datetime.now(UTC)
        graph = _ProbabilisticGraph(
            self.module_id, evidence.evidence_id, now, self._config.default_confidence
        )
        findings: list[Finding] = []
        for claim in claims:
            self._map_claim(claim, graph)
            findings.append(self._claim_finding(claim, evidence, now))

        entities, relationships = graph.build()
        # No artifacts, ever: this module writes no derived files and stores no
        # content (constraint 2).
        result = ModuleResult(
            output_type=self.output_type,
            entities=entities,
            relationships=relationships,
            findings=findings,
        )
        validate_result(self.output_type, result)  # probabilistic => confidence required (R4)
        return result

    # -- helpers ------------------------------------------------------------

    def _read_query(self, evidence: Evidence) -> str:
        """An optional case-scoping filter (a group/victim name) from the reference."""
        path = evidence.copy_path
        if path.is_file():
            return path.read_text(encoding="utf-8", errors="replace").strip()
        return ""

    @staticmethod
    def _matches(claim: LeakClaim, query: str) -> bool:
        if not query:
            return True
        needle = query.lower()
        return needle in claim.group.lower() or needle in claim.victim.lower()

    def _map_claim(self, claim: LeakClaim, graph: _ProbabilisticGraph) -> None:
        source = claim.source_url
        victim = graph.entity(
            EntityType.VICTIM_ORG, claim.victim, source_feed=source, group=claim.group
        )
        group = graph.entity(
            EntityType.ALIAS, claim.group, source_feed=source, role="ransomware-group"
        )
        # The claim runs from the group to the victim: the group CLAIMED (self-reported,
        # on its leak site) to have data from the victim. This is NOT ATTRIBUTED_TO —
        # that edge is reserved for scored attribution of observed activity (Prompt 4.3);
        # a leak-site listing is an unverified assertion, not proven attribution.
        graph.relate(RelationshipType.CLAIMED, group, victim)
        for onion in claim.onion_addresses:
            graph.entity(EntityType.ONION_ADDRESS, onion, source_feed=source, group=claim.group)
        for wallet in claim.wallets:
            # Wallet reuses the shared contract normalizer (EIP-55 / base58) so it
            # correlates with the same wallet seen in crypto tracing (Prompt 3.1).
            graph.entity(EntityType.WALLET, wallet, source_feed=source, group=claim.group)
        if claim.credential_count is not None:
            reference = f"{claim.credential_count} credentials claimed"
            graph.entity(
                EntityType.LEAKED_CREDENTIAL,
                reference,
                source_feed=source,
                credential_count=claim.credential_count,
                note="count/reference only; no credential content collected",
            )

    def _claim_finding(self, claim: LeakClaim, evidence: Evidence, when: datetime) -> Finding:
        disclosed = claim.disclosed.date().isoformat() if claim.disclosed else "an unstated date"
        described = f" Claimed data: {claim.description}." if claim.description else ""
        summary = (
            f"Threat group {claim.group!r} claims on its leak site to have data from victim "
            f"{claim.victim!r} (disclosed {disclosed}).{described} "
            f"Source feed: {claim.source_url}. This is an unverified, self-reported attacker "
            "claim — an indicator, not confirmed evidence, and not a determination that a breach "
            "occurred in this case."
        )
        return Finding.model_validate(
            {
                "summary": summary,
                "timestamp": claim.disclosed or when,
                "evidence_id": evidence.evidence_id,
                "module_id": self.module_id,
                "output_type": "probabilistic",
                "confidence": self._config.default_confidence,
                "method_description": _METHOD,
                "limitations": _LIMITATIONS,
            }
        )


def build_module() -> DarkwebModule:
    """Zero-argument factory for registry discovery (entry point ``qaif.modules``)."""
    return DarkwebModule(DarkwebConfig.from_env())
