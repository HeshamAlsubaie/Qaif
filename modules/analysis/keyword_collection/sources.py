"""The fan-out seam: one uniform keyword-search source, three adapters over reused backends.

The orchestrator is written against :class:`KeywordSearchSource` — *keyword -> a list of
normalized :class:`KeywordHit`* — and knows nothing about which connector produced a hit. Each
adapter is a THIN wrapper over an EXISTING module's search seam; this module writes no API
client, no HTTP code, and constructs no arbitrary URL:

* :class:`RansomwareLiveSearch` wraps :meth:`DarkwebModule.search_victims` (the ransomware.live
  static-mirror keyword filter) and maps each leak claim to a ``VictimOrg`` + ``Alias`` +
  ``Alias --CLAIMED--> VictimOrg`` (the darkweb module's own field mapping and edge semantics).
* :class:`OtxPulseSearch` wraps :meth:`OtxSource.search_pulses` (OTX ``/search/pulses``) and maps
  each pulse's malware families to ``MalwareFamily`` and its named adversary to ``ThreatActor``.
* :class:`MalwareBazaarSearch` wraps :meth:`MalwareBazaarSource.search` (MalwareBazaar
  ``get_siginfo``) and maps a family/signature hit to a ``MalwareFamily`` carrying the sample
  count and a bounded set of sample hashes as leads.

Every §5 entity type here is reused, never invented, so the same actor/family seen via keyword
correlates with the same node seen elsewhere. The two sources that are NOT keyword-searchable on
the current free tier are recorded (never silently skipped) in :data:`EXCLUDED_SOURCES`.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Protocol, runtime_checkable

from core.contracts import EntityType, RelationshipType
from modules.analysis.classifier.sources import MalwareBazaarSearchResult, MalwareBazaarSource
from modules.analysis.osint.sources import OtxPulseHit, OtxSource
from modules.ingestion.darkweb.feeds import LeakClaim
from modules.ingestion.darkweb.module import DarkwebModule

_RANSOMWARELIVE = "Ransomware.live"
_OTX = "OTX"
_MALWAREBAZAAR = "MalwareBazaar"

# The number of MalwareBazaar sample hashes carried on a family hit as leads (bounded so a
# prolific family cannot bloat the entity; the full count is recorded separately).
_MAX_SAMPLE_HASH_LEADS = 5

# Sources QAIF has connectors for but that are NOT keyword-searchable on the current free tier.
# Recorded as excluded-with-reason findings (omission visibility) — never silently skipped.
EXCLUDED_SOURCES: tuple[tuple[str, str], ...] = (
    (
        "VirusTotal",
        "keyword/intelligence search is a PAID VT feature; the free tier is exact-hash lookup "
        "only, so a keyword cannot be searched on this tier",
    ),
    (
        "Shodan",
        "/shodan/host/search costs query credits the free/OSS plan does not have, so a keyword "
        "host search cannot be run on this tier",
    ),
)


# -- normalized hit ---------------------------------------------------------


@dataclass(frozen=True)
class EntitySpec:
    """A §5 entity a hit contributes: canonical type + value + provenance attributes."""

    entity_type: EntityType
    value: str
    attributes: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class RelationshipSpec:
    """A relationship a hit contributes; endpoints named by ``(type, value)``, resolved on build."""

    rel_type: RelationshipType
    source: tuple[EntityType, str]
    target: tuple[EntityType, str]


@dataclass(frozen=True)
class KeywordHit:
    """One normalized search hit: its source provenance plus the §5 entities/edges it yields.

    A hit is a LEAD, not a confirmed fact — ``source`` names which connector returned it and
    ``reference`` is the source-native locator (feed URL, pulse id, query). ``entities`` and
    ``relationships`` are the canonical §5 nodes/edges the hit maps to (reusing existing types).
    """

    source: str
    title: str
    kind: str
    reference: str
    entities: tuple[EntitySpec, ...] = ()
    relationships: tuple[RelationshipSpec, ...] = ()


@runtime_checkable
class KeywordSearchSource(Protocol):
    """The orchestrator's view of a keyword-searchable connector: keyword -> hits."""

    source_name: str

    def search(self, keyword: str) -> list[KeywordHit]: ...


# -- Ransomware.live (darkweb static-mirror victim/group search) ------------


class RansomwareLiveSearch:
    """Keyword search over ransomware.live victims — wraps the darkweb module's search seam."""

    source_name = _RANSOMWARELIVE

    def __init__(self, darkweb: DarkwebModule, max_hits: int) -> None:
        self._darkweb = darkweb
        self._max_hits = max_hits

    def search(self, keyword: str) -> list[KeywordHit]:
        claims = self._darkweb.search_victims(keyword)[: self._max_hits]
        return [self._to_hit(claim) for claim in claims]

    @staticmethod
    def _to_hit(claim: LeakClaim) -> KeywordHit:
        victim_attributes: dict[str, Any] = {"group": claim.group}
        if claim.country is not None:
            victim_attributes["country"] = claim.country
        if claim.activity is not None:
            victim_attributes["sector"] = claim.activity
        entities = (
            EntitySpec(EntityType.VICTIM_ORG, claim.victim, victim_attributes),
            EntitySpec(EntityType.ALIAS, claim.group, {"role": "ransomware-group"}),
        )
        # The group CLAIMED (self-reported, on its leak site) to hold the victim's data — the
        # darkweb module's own edge semantics (NOT ATTRIBUTED_TO: an unverified assertion).
        relationships = (
            RelationshipSpec(
                RelationshipType.CLAIMED,
                (EntityType.ALIAS, claim.group),
                (EntityType.VICTIM_ORG, claim.victim),
            ),
        )
        return KeywordHit(
            source=_RANSOMWARELIVE,
            title=claim.victim,
            kind="victim-claim",
            reference=claim.source_url,
            entities=entities,
            relationships=relationships,
        )


# -- OTX (/search/pulses) ---------------------------------------------------


class OtxPulseSearch:
    """Keyword search over OTX pulses — wraps :meth:`OtxSource.search_pulses`."""

    source_name = _OTX

    def __init__(self, otx: OtxSource, max_hits: int, limit: int) -> None:
        self._otx = otx
        self._max_hits = max_hits
        self._limit = limit

    def search(self, keyword: str) -> list[KeywordHit]:
        pulses = self._otx.search_pulses(keyword, limit=self._limit)[: self._max_hits]
        return [self._to_hit(pulse) for pulse in pulses]

    @staticmethod
    def _to_hit(pulse: OtxPulseHit) -> KeywordHit:
        entities: list[EntitySpec] = [
            EntitySpec(
                EntityType.MALWARE_FAMILY,
                family,
                {"basis": "OTX pulse malware_families"},
            )
            for family in pulse.families
        ]
        if pulse.adversary is not None:
            entities.append(
                EntitySpec(
                    EntityType.THREAT_ACTOR,
                    pulse.adversary,
                    {"basis": "OTX pulse adversary"},
                )
            )
        return KeywordHit(
            source=_OTX,
            title=pulse.name,
            kind="pulse",
            reference=pulse.pulse_id or pulse.name,
            entities=tuple(entities),
        )


# -- MalwareBazaar (get_siginfo family/signature search) --------------------


class MalwareBazaarSearch:
    """Keyword search over MalwareBazaar by family/signature (wraps the MalwareBazaar seam)."""

    source_name = _MALWAREBAZAAR

    def __init__(self, malwarebazaar: MalwareBazaarSource, limit: int) -> None:
        self._malwarebazaar = malwarebazaar
        self._limit = limit

    def search(self, keyword: str) -> list[KeywordHit]:
        result = self._malwarebazaar.search(keyword, limit=self._limit)
        if not result.present:
            return []
        return [self._to_hit(keyword, result)]

    @staticmethod
    def _to_hit(keyword: str, result: MalwareBazaarSearchResult) -> KeywordHit:
        family = result.family or keyword
        attributes: dict[str, Any] = {
            "basis": "MalwareBazaar get_siginfo (family/signature search)",
            "sample_count": result.sample_count,
            # A bounded set of matching sample hashes as leads (never the samples themselves).
            "sample_hash_leads": list(result.sample_hashes[:_MAX_SAMPLE_HASH_LEADS]),
        }
        return KeywordHit(
            source=_MALWAREBAZAAR,
            title=family,
            kind="malware_family",
            reference="get_siginfo",
            entities=(EntitySpec(EntityType.MALWARE_FAMILY, family, attributes),),
        )
