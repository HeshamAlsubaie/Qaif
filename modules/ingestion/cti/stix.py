"""Map STIX 2.1 objects to canonical §5 entities — interchange format ONLY.

STIX is how CTI sources are *read*; it is never a stored entity type and never
appears in the case graph. This module turns a STIX bundle (a plain dict, as MISP
and OpenCTI emit) into candidate canonical entities and relationships. It has no
knowledge of the case graph and stores nothing — the module decides, per mode,
what (if anything) joins the graph.

Only the §5 types this module maps are produced: STIX ``ipv4-addr``/``ipv6-addr``
→ IP, ``domain-name`` → Domain, ``file`` → FileHash, ``attack-pattern`` →
MitreTechnique, ``threat-actor`` → ThreatActor, ``campaign`` → Campaign. STIX
``indicator`` patterns are parsed for a single supported observable. Any other
STIX type is ignored — never mapped to an invented entity type.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

from core.contracts import EntityType, RelationshipType

# STIX SCO type -> canonical entity type (for the direct observable objects).
_SCO_MAP: dict[str, EntityType] = {
    "ipv4-addr": EntityType.IP,
    "ipv6-addr": EntityType.IP,
    "domain-name": EntityType.DOMAIN,
}

# STIX SDO type -> canonical entity type.
_SDO_MAP: dict[str, EntityType] = {
    "attack-pattern": EntityType.MITRE_TECHNIQUE,
    "threat-actor": EntityType.THREAT_ACTOR,
    "campaign": EntityType.CAMPAIGN,
}

# STIX relationship_type values that we express as ATTRIBUTED_TO. STIX has many
# relationship verbs; for CTI attribution the case graph uses the single canonical
# ATTRIBUTED_TO edge (documented simplification).
_ATTRIBUTION_RELS = frozenset({"attributed-to", "uses", "indicates", "related-to"})

# STIX MITRE ATT&CK external-reference source names.
_MITRE_SOURCES = frozenset({"mitre-attack", "mitre-pre-attack", "mitre-mobile-attack"})

# Extract a single supported observable from a simple STIX indicator pattern such
# as ``[file:hashes.'SHA-256' = 'abc']`` or ``[ipv4-addr:value = '1.2.3.4']``.
_PATTERN_HASH = re.compile(r"file:hashes\.(?:'?[\w-]+'?)\s*=\s*'([0-9a-fA-F]+)'")
_PATTERN_IPV4 = re.compile(r"ipv4-addr:value\s*=\s*'([^']+)'")
_PATTERN_IPV6 = re.compile(r"ipv6-addr:value\s*=\s*'([^']+)'")
_PATTERN_DOMAIN = re.compile(r"domain-name:value\s*=\s*'([^']+)'")


@dataclass(frozen=True)
class MappedEntity:
    """A canonical entity candidate derived from one STIX object."""

    entity_type: EntityType
    value: str
    stix_id: str
    attributes: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class MappedRelationship:
    """A canonical relationship candidate derived from a STIX relationship object."""

    source_stix_id: str
    target_stix_id: str
    relationship_type: RelationshipType


def _best_file_hash(hashes: dict[str, Any]) -> tuple[str, str] | None:
    """Prefer SHA-256 > SHA-1 > MD5 from a STIX file object's hashes."""
    for label, key in (("sha256", "SHA-256"), ("sha1", "SHA-1"), ("md5", "MD5")):
        for candidate in (key, key.replace("-", ""), label, label.upper()):
            value = hashes.get(candidate)
            if isinstance(value, str) and value:
                return value, label
    return None


def _map_indicator_pattern(pattern: str) -> tuple[EntityType, str] | None:
    """Extract one supported observable from a STIX indicator pattern."""
    for regex, entity_type in (
        (_PATTERN_HASH, EntityType.FILE_HASH),
        (_PATTERN_IPV4, EntityType.IP),
        (_PATTERN_IPV6, EntityType.IP),
        (_PATTERN_DOMAIN, EntityType.DOMAIN),
    ):
        match = regex.search(pattern)
        if match:
            return entity_type, match.group(1)
    return None


def _mitre_external_id(obj: dict[str, Any]) -> str | None:
    for ref in obj.get("external_references", []) or []:
        if isinstance(ref, dict) and ref.get("source_name") in _MITRE_SOURCES:
            external_id = ref.get("external_id")
            if isinstance(external_id, str) and external_id:
                return external_id
    return None


def _map_object(obj: dict[str, Any]) -> MappedEntity | None:
    stix_type = obj.get("type")
    stix_id = obj.get("id", "")
    if not isinstance(stix_type, str) or not stix_id:
        return None

    if stix_type in _SCO_MAP:
        value = obj.get("value")
        if isinstance(value, str) and value:
            return MappedEntity(_SCO_MAP[stix_type], value, stix_id, {"stix_type": stix_type})

    if stix_type == "file":
        hashes = obj.get("hashes")
        if isinstance(hashes, dict):
            best = _best_file_hash(hashes)
            if best is not None:
                value, hash_type = best
                return MappedEntity(
                    EntityType.FILE_HASH,
                    value,
                    stix_id,
                    {"stix_type": "file", "hash_type": hash_type},
                )

    if stix_type in _SDO_MAP:
        entity_type = _SDO_MAP[stix_type]
        if entity_type is EntityType.MITRE_TECHNIQUE:
            value = _mitre_external_id(obj) or obj.get("name")
        else:
            value = obj.get("name")
        if isinstance(value, str) and value:
            return MappedEntity(entity_type, value, stix_id, {"stix_type": stix_type})

    if stix_type == "indicator":
        pattern = obj.get("pattern")
        if isinstance(pattern, str):
            parsed = _map_indicator_pattern(pattern)
            if parsed is not None:
                entity_type, value = parsed
                return MappedEntity(entity_type, value, stix_id, {"stix_type": "indicator"})

    return None


def map_bundle(bundle: dict[str, Any]) -> tuple[list[MappedEntity], list[MappedRelationship]]:
    """Map a STIX bundle to canonical entity/relationship candidates.

    Unsupported STIX types are silently skipped — never mapped to a non-canonical
    entity type. Relationship objects whose verb is an attribution verb become
    ATTRIBUTED_TO edges between mapped objects.
    """
    entities: list[MappedEntity] = []
    relationships: list[MappedRelationship] = []
    for obj in bundle.get("objects", []) or []:
        if not isinstance(obj, dict):
            continue
        if obj.get("type") == "relationship":
            verb = obj.get("relationship_type")
            source_ref, target_ref = obj.get("source_ref"), obj.get("target_ref")
            if (
                verb in _ATTRIBUTION_RELS
                and isinstance(source_ref, str)
                and isinstance(target_ref, str)
            ):
                relationships.append(
                    MappedRelationship(source_ref, target_ref, RelationshipType.ATTRIBUTED_TO)
                )
            continue
        mapped = _map_object(obj)
        if mapped is not None:
            entities.append(mapped)
    return entities, relationships
