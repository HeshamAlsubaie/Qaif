"""The darkweb ingestion module — passive, feeds-only, probabilistic.

``module_id = "ingestion.darkweb"``, ``output_type = "probabilistic"``. The
highest-legal-sensitivity module in the project. Every constraint below is
enforced in code, not merely documented:

1. **No interaction.** The only network capability is reading feeds (see
   :mod:`.client`). There is no post/submit/upload path to disable.
2. **Never download or store victim data.** The module records only *metadata*
   (group, victim org, disclosure dates, claimed-data description, source feed
   URL) and emits NO artifacts. It holds no evidence-store/DB client, so there is
   no path to write leaked-content bytes anywhere. The attacker's ``description``
   is opaque claim text: it is recorded as Finding text and is NEVER parsed for
   PII (R9).
3. **No direct onion access.** If the config asks for it, ``__init__`` RAISES
   (feeds-only build); it never silently falls back or quietly enables it.
4. **Network isolation.** Feed access goes through a dedicated, allowlisted egress
   that is not, and cannot be built from, the evidence store's client.
6. **Probabilistic (R4).** A group's leak-site claim is a self-reported assertion,
   not proven evidence: every entity, relationship, and finding carries a
   confidence and lands in the probabilistic tables, with method_description and
   limitations spelling out why it may be wrong.

The live source is the static JSON mirror ``data.ransomware.live`` (``/victims.json``,
``/groups.json``) — keyless and un-gated. The old ``api.ransomware.live`` REST host
is Cloudflare-gated and never serves JSON to this connector (docs/ENVIRONMENT.md §14).
"""

from __future__ import annotations

import json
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
from core.contracts.common import require_utc, zone_provenance

from .cache import RateLimiter, ResponseCache
from .client import DarkwebFeedClient, FeedClient
from .config import DarkwebConfig
from .errors import DirectAccessNotAuthorizedError
from .feeds import (
    LeakClaim,
    onions_for_group,
    parse_groups,
    parse_victims,
)

_MODULE_ID = "ingestion.darkweb"
_MODULE_VERSION = "1.1.0"
_OUTPUT_TYPE: OutputType = "probabilistic"

# Evidence/reference types this module accepts (constraint 7).
_FEED_TYPES = frozenset(
    {"darkweb-feed", "darkweb", "leak-feed", "ransomware-feed", "darkweb-reference"}
)

_METHOD = (
    "Derived from the static JSON mirror at data.ransomware.live (keyless, public, un-gated), "
    "which republishes threat groups' own leak-site posts as structured metadata (group handle, "
    "victim title, discovery date, attacker-claimed publish date, country, sector, and source "
    "links). Only metadata is read — the leaked content is never fetched or stored, and the "
    "attacker's free-text claim is recorded verbatim as an opaque string, never mined for data."
)
_LIMITATIONS = (
    "Restates the attacker's self-reported leak-site claim, which is unverifiable and may be "
    "false, exaggerated, recycled, duplicated across re-posts, or later removed; some groups in "
    "the source are explicitly flagged as unreliable. Presence in the mirror is not proof a "
    "breach occurred or that any named data is authentic — it is an indicator, not confirmed "
    "evidence."
)


@dataclass(frozen=True)
class _Target:
    """A resolved lookup: ``mode`` in {group, keyword, groups} + value."""

    mode: str
    value: str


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
        # A dedicated, allowlisted read-only egress with mandatory caching + rate
        # limiting. NO evidence-store/DB client is held: the module structurally
        # cannot write leaked content anywhere.
        self._client: FeedClient = feed_client or DarkwebFeedClient(
            config.allowed_hosts,
            config.timeout_seconds,
            config.api_key,
            cache=ResponseCache(
                config.cache_dir or (Path.home() / ".cache" / "qaif-darkweb"),
                config.cache_ttl_seconds,
            ),
            limiter=RateLimiter(config.min_query_interval_seconds),
            max_retries=config.max_retries,
        )

    def supports(self, evidence: Evidence) -> bool:
        """Gate on the darkweb-feed evidence/reference type (constraint 7)."""
        return evidence.evidence_type.strip().lower() in _FEED_TYPES

    def analyze(self, evidence: Evidence, workdir: Path) -> ModuleResult:
        """Read the data.ransomware.live static mirror and emit probabilistic indicators.

        The case reference selects the lookup (constraint 7): a group name filters
        ``/victims.json`` by ``group_name`` (and reads that group's onion mirrors
        from ``/groups.json``), a keyword filters ``/victims.json`` by victim title
        or group handle, and an empty/``groups`` reference enumerates ``/groups.json``.
        Emits VictimOrg/Alias/OnionAddress entities (each with a confidence), an
        Alias(group)→CLAIMED→VictimOrg edge (self-reported, not attribution), and a
        probabilistic Finding per claim. Emits NO artifacts and never fetches leaked
        content — only metadata JSON. The attacker's ``description`` is recorded as
        Finding text only and is never parsed for PII (R9).
        """
        target = self._parse_reference(evidence)
        base = self._config.feed_base_url.rstrip("/")
        now = datetime.now(UTC)
        graph = _ProbabilisticGraph(
            self.module_id, evidence.evidence_id, now, self._config.default_confidence
        )
        findings: list[Finding] = []

        if target.mode == "groups":
            url = f"{base}/groups.json"
            profiles = parse_groups(self._client.get_json(url))
            for profile in profiles:
                graph.entity(
                    EntityType.ALIAS, profile.name, source_feed=url, role="ransomware-group"
                )
                # Onion mirrors are passive infra published by the mirror — emitted as
                # entities, with no group->onion edge (they are not a CLAIMED assertion).
                for onion in profile.onions:
                    graph.entity(
                        EntityType.ONION_ADDRESS, onion, source_feed=url, group=profile.name
                    )
            findings.append(self._groups_finding([p.name for p in profiles], evidence, url, now))
        else:
            victims_url = f"{base}/victims.json"
            group_onions: tuple[str, ...] = ()
            if target.mode == "group":
                group_onions = onions_for_group(
                    self._client.get_json(f"{base}/groups.json"), target.value
                )
            payload = self._client.get_json(victims_url)  # read-only; metadata JSON only
            for claim in self._select(parse_victims(payload, victims_url), target):
                self._map_claim(claim, graph, group_onions)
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

    # -- keyword search seam (analysis.keyword_collection) ------------------

    def search_victims(self, keyword: str) -> list[LeakClaim]:
        """Keyword-SEARCH the ransomware.live victims mirror; return matching leak-claim metadata.

        A thin search seam added for ``analysis.keyword_collection`` — the source logic stays
        here where the read-only feed client, its cache, its rate-limiter, and the
        :func:`parse_victims` field mapping already live. It reuses the exact same client-side
        filter :meth:`analyze` uses for a keyword reference (substring of the victim title or the
        group handle over the cached static dump). No new egress, no new client, no onion access:
        it reads the same keyless static JSON mirror and never fetches leaked content (R9).
        """
        base = self._config.feed_base_url.rstrip("/")
        url = f"{base}/victims.json"
        payload = self._client.get_json(url)  # read-only; metadata JSON only, cached
        return self._select(parse_victims(payload, url), _Target("keyword", keyword))

    # -- helpers ------------------------------------------------------------

    def _parse_reference(self, evidence: Evidence) -> _Target:
        """Resolve the case reference to a lookup target.

        Accepts a JSON object (``{"group": …}``, ``{"keyword": …}``, or
        ``{"groups": true}``) or a bare string (treated as a keyword search). An
        empty/absent reference enumerates groups.
        """
        path = evidence.copy_path
        text = path.read_text(encoding="utf-8", errors="replace").strip() if path.is_file() else ""
        if not text:
            return _Target("groups", "")
        try:
            payload = json.loads(text)
        except json.JSONDecodeError:
            return _Target("keyword", text)
        if isinstance(payload, dict):
            group = payload.get("group")
            if isinstance(group, str) and group.strip():
                return _Target("group", group.strip())
            keyword = payload.get("keyword")
            if isinstance(keyword, str) and keyword.strip():
                return _Target("keyword", keyword.strip())
            if payload.get("groups"):
                return _Target("groups", "")
        return _Target("keyword", text)

    @staticmethod
    def _select(claims: list[LeakClaim], target: _Target) -> list[LeakClaim]:
        """Filter the full victims dump to the claims the reference asks for.

        The static mirror ships one flat array of every claim, so selection is done
        client-side: a group lookup matches ``group_name`` exactly (case-insensitive),
        a keyword lookup matches a substring of the victim title or group handle.
        """
        needle = target.value.strip().lower()
        if not needle:
            return claims
        if target.mode == "group":
            return [c for c in claims if c.group.lower() == needle]
        return [c for c in claims if needle in c.victim.lower() or needle in c.group.lower()]

    def _map_claim(
        self, claim: LeakClaim, graph: _ProbabilisticGraph, group_onions: tuple[str, ...] = ()
    ) -> None:
        source = claim.source_url
        victim_attrs: dict[str, object] = {"source_feed": source, "group": claim.group}
        if claim.country is not None:
            victim_attrs["country"] = claim.country  # metadata attribute (often absent)
        if claim.activity is not None:
            victim_attrs["sector"] = claim.activity  # 'activity' == victim sector
        if claim.post_url is not None:
            victim_attrs["post_url"] = claim.post_url  # provenance link, NOT an entity
        if claim.website is not None:
            victim_attrs["website"] = claim.website  # provenance link, NOT an entity
        # `discovered` and `published` are two DISTINCT events. Both are UTC-normalized
        # and both keep an R8 companion recording their original zone.
        if claim.discovered is not None:
            victim_attrs["discovered"] = require_utc(claim.discovered).isoformat()
            victim_attrs["discovered_original_tz"] = zone_provenance(claim.discovered)
        if claim.published is not None:
            victim_attrs["published"] = require_utc(claim.published).isoformat()
            victim_attrs["published_original_tz"] = zone_provenance(claim.published)
        if claim.extra_counts:
            # extrainfos counts only (never content) — carried as metadata (R9).
            victim_attrs["extrainfos"] = dict(claim.extra_counts)
        victim = graph.entity(EntityType.VICTIM_ORG, claim.victim, **victim_attrs)
        group = graph.entity(
            EntityType.ALIAS, claim.group, source_feed=source, role="ransomware-group"
        )
        # The claim runs from the group to the victim: the group CLAIMED (self-reported,
        # on its leak site) to have data from the victim. This is NOT ATTRIBUTED_TO —
        # that edge is reserved for scored attribution of observed activity (Prompt 4.3);
        # a leak-site listing is an unverified assertion, not proven attribution.
        graph.relate(RelationshipType.CLAIMED, group, victim)
        for onion in group_onions:
            graph.entity(EntityType.ONION_ADDRESS, onion, source_feed=source, group=claim.group)

    def _claim_finding(self, claim: LeakClaim, evidence: Evidence, when: datetime) -> Finding:
        discovered = (
            require_utc(claim.discovered).date().isoformat()
            if claim.discovered
            else "an unstated date"
        )
        published = (
            f" Attacker-claimed publish date {require_utc(claim.published).date().isoformat()}."
            if claim.published
            else ""
        )
        # R9: `description` is opaque claim text — copied verbatim into the finding,
        # NEVER parsed. No entity is ever derived from it.
        described = f" Claimed data: {claim.description}." if claim.description else ""
        located = f" Victim country: {claim.country}." if claim.country else ""
        sector = f" Sector: {claim.activity}." if claim.activity else ""
        summary = (
            f"Threat group {claim.group!r} claims on its leak site to have data from victim "
            f"{claim.victim!r} (discovered {discovered}).{published}{located}{sector}{described} "
            f"Source: {claim.source_url}. This is an unverified, self-reported attacker "
            "claim — an indicator, not confirmed evidence, and not a determination that a breach "
            "occurred in this case."
        )
        # The finding's timestamp is the observed 'discovered' event (an aware datetime;
        # the Finding model UTC-normalizes it and records its R8 companion).
        return self._finding(summary, claim.discovered or when, evidence)

    def _groups_finding(
        self, names: list[str], evidence: Evidence, url: str, when: datetime
    ) -> Finding:
        summary = (
            f"Enumerated {len(names)} ransomware group handle(s) tracked by ransomware.live "
            f"(source: {url}). A directory of self-identified leak-site operators — an indicator "
            "set, not confirmed evidence, and not a determination that any group is involved in "
            "this case."
        )
        return self._finding(summary, when, evidence)

    def _finding(self, summary: str, timestamp: datetime, evidence: Evidence) -> Finding:
        return Finding.model_validate(
            {
                "summary": summary,
                "timestamp": timestamp,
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
