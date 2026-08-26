"""The CTI ingestion module: match/enrich case evidence against threat intel.

``module_id = "ingestion.cti"``, ``output_type = "confirmed"``.

THE BOUNDARY (the core of this module). CTI sources are full of indicators about
*other people's* incidents. Pulling them into the case graph as case evidence
destroys the thesis. So there are two distinct modes, enforced in the type system:

* **INGEST** (:meth:`CtiModule.analyze`) — given evidence in the case (an IOC/Sigma
  file), match against CTI and emit only the entities that are genuinely
  case-observed: the indicators that are *in the evidence file*. Everything the
  match reveals about the indicator *elsewhere* — associated actors, campaigns, and
  MITRE techniques — goes into Finding text with ``evidence_id`` provenance, NOT
  into the graph. The connector emits **no MitreTechnique entities and no
  relationships**: a technique becomes a case entity only when derived from
  evidence actually observed in this case (sandbox behaviour, classifier result,
  explicit investigator action). Otherwise Prompt 4.3 attribution would score
  imported context against actor profiles built from the same kind of context, and
  the signal collapses.

* **ENRICHMENT** (:meth:`CtiModule.enrich`) — given an entity ALREADY in the case,
  attach context (first-seen, associated actors/campaigns/techniques) as attributes
  on that existing entity and as Findings. It returns an :class:`EnrichmentResult`,
  which has **no entities and no relationships fields** — it is structurally
  incapable of adding a node or edge to the case graph.

A CTI match is a *confirmed fact* ("this hash is recorded in MISP event N"), never
a claim the indicator is malicious in this case; the Finding text keeps that line.
Confirmed output carries no confidence (R4).
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from core.contracts import (
    Entity,
    EntityType,
    Evidence,
    Finding,
    ModuleError,
    ModuleResult,
    OutputType,
    normalize_value,
    validate_result,
)

from . import sigma
from .config import CtiConfig
from .sources import CtiSource
from .stix import map_bundle

_MODULE_ID = "ingestion.cti"
_MODULE_VERSION = "1.0.0"
_OUTPUT_TYPE: OutputType = "confirmed"

# Evidence types accepted for INGEST, plus the marker for enrichment inputs.
_INGEST_TYPES = frozenset(
    {"ioc", "text", "txt", "log", "csv", "cti", "stix", "sigma", "yml", "yaml", "feed"}
)
_ENTITY_REFERENCE_TYPE = "entity-reference"
_INGEST_EXTENSIONS = frozenset({"ioc", "txt", "csv", "yml", "yaml", "sigma"})

_HASH_RE = re.compile(r"^(?:[0-9a-fA-F]{32}|[0-9a-fA-F]{40}|[0-9a-fA-F]{64})$")
_DOMAIN_RE = re.compile(r"^(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,}$")

_NOT_MALICIOUS = (
    "This is a confirmed match against threat intelligence — a verifiable fact that "
    "this indicator is recorded in CTI — NOT a determination that it is malicious in "
    "this case."
)


def _classify(value: str) -> EntityType | None:
    """Classify a raw indicator line as IP/FileHash/Domain, or None."""
    candidate = value.strip()
    if _HASH_RE.match(candidate):
        return EntityType.FILE_HASH
    try:
        ipaddress.ip_address(candidate)
    except ValueError:
        pass
    else:
        return EntityType.IP
    if _DOMAIN_RE.match(candidate):
        return EntityType.DOMAIN
    return None


def _read_indicators(text: str) -> list[tuple[EntityType, str]]:
    """Parse a one-indicator-per-line IOC file into (type, value) pairs."""
    indicators: list[tuple[EntityType, str]] = []
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        entity_type = _classify(stripped)
        if entity_type is not None:
            indicators.append((entity_type, stripped))
    return indicators


@dataclass(frozen=True)
class EnrichmentResult:
    """Context for an EXISTING case entity — attributes and findings only.

    Has no ``entities`` or ``relationships`` field: enrichment is structurally
    incapable of adding a node or edge to the case graph. :meth:`apply_to` merges
    the attributes into an existing entity, producing a new (frozen) entity with
    the *same identity*, so applying enrichment never changes the case's entity
    count.
    """

    attributes: dict[str, Any]
    findings: tuple[Finding, ...] = ()
    errors: tuple[ModuleError, ...] = ()

    def apply_to(self, entity: Entity) -> Entity:
        """Return *entity* with the enrichment attributes merged in (same identity)."""
        return Entity.model_validate(
            {
                "entity_type": entity.entity_type,
                "value": entity.value,
                "first_seen": entity.first_seen,
                "last_seen": entity.last_seen,
                "source_module": entity.source_module,
                "attributes": {**entity.attributes, **self.attributes},
            }
        )


_Key = tuple[str, str]


@dataclass
class _EntityBuilder:
    """Deduped, case-observed entity output for INGEST.

    Emits entities only — the CTI connector never seeds the graph with
    relationships or with MitreTechnique/ThreatActor/Campaign nodes. Those are
    context about the indicator *elsewhere* (see the module docstring), so they
    live in Finding text, keyed to the case by ``evidence_id``.
    """

    module_id: str
    when: datetime
    _obs: dict[_Key, tuple[EntityType, str, dict[str, Any]]] = field(default_factory=dict)
    _order: list[_Key] = field(default_factory=list)

    def entity(self, entity_type: EntityType, value: str, **attributes: str) -> _Key:
        key = (entity_type.value, normalize_value(entity_type, value))
        if key not in self._obs:
            self._obs[key] = (entity_type, value, dict(attributes))
            self._order.append(key)
        return key

    def build(self) -> list[Entity]:
        entities: list[Entity] = []
        for key in self._order:
            entity_type, value, attributes = self._obs[key]
            entities.append(
                Entity.model_validate(
                    {
                        "entity_type": entity_type,
                        "value": value,
                        "first_seen": self.when,
                        "last_seen": self.when,
                        "source_module": self.module_id,
                        "attributes": attributes,
                    }
                )
            )
        return entities


class CtiModule:
    """Match/enrich case evidence against CTI — with the INGEST/ENRICHMENT boundary."""

    module_id: str = _MODULE_ID
    module_version: str = _MODULE_VERSION
    output_type: OutputType = _OUTPUT_TYPE

    def __init__(self, config: CtiConfig, sources: list[CtiSource] | None = None) -> None:
        self._config = config
        if sources is None:
            from .sources import build_sources  # noqa: PLC0415 (real sources; not unit-tested)

            sources = list(build_sources(config))
        self._sources = sources

    def supports(self, evidence: Evidence) -> bool:
        """Gate on ingestable evidence types, plus the enrichment entity-reference."""
        etype = evidence.evidence_type.strip().lower()
        if etype in _INGEST_TYPES or etype == _ENTITY_REFERENCE_TYPE:
            return True
        extension = Path(evidence.original_filename).suffix.lstrip(".").lower()
        return extension in _INGEST_EXTENSIONS

    # -- INGEST -------------------------------------------------------------

    def analyze(self, evidence: Evidence, workdir: Path) -> ModuleResult:
        """INGEST: emit the case-observed indicators matched in CTI, plus Findings.

        Only indicators present in the evidence file (case-observed) become
        entities, and only when they match at least one CTI source. Everything the
        match reveals about the indicator *elsewhere* — associated actors,
        campaigns, and MITRE techniques — goes into Finding text with ``evidence_id``
        provenance, NOT into the graph. The CTI connector never seeds the graph with
        MitreTechnique entities: a technique becomes a case entity only when derived
        from evidence actually observed in this case (a sandbox behaviour, a
        classifier result, an explicit investigator action) — otherwise Prompt 4.3
        attribution would score imported context against actor profiles built from
        the same kind of context. So this module emits no MitreTechnique entities
        and no relationships.
        """
        text = evidence.copy_path.read_text(encoding="utf-8", errors="replace")
        now = datetime.now(UTC)
        builder = _EntityBuilder(self.module_id, now)
        findings: list[Finding] = []

        for entity_type, raw in _read_indicators(text):
            bundles = self._query_all(entity_type, raw)
            matched = {name: b for name, b in bundles.items() if b.get("objects")}
            if not matched:
                continue  # unmatched: not CTI-relevant here (raw extraction is another module)
            builder.entity(entity_type, raw, cti_matched="true")
            techniques, actors, campaigns = self._collect_context(matched)
            findings.append(
                self._match_finding(
                    evidence, entity_type, raw, sorted(matched), actors, campaigns, techniques, now
                )
            )

        # Sigma rules reference the techniques they detect. That is reference
        # context (what the rule looks for), not techniques observed in this case,
        # so it goes to a Finding too — never to MitreTechnique entities.
        sigma_techniques = sigma.extract_techniques(text)
        if sigma_techniques:
            findings.append(self._sigma_finding(evidence, sigma_techniques, now))

        result = ModuleResult(
            output_type=self.output_type, entities=builder.build(), findings=findings
        )
        validate_result(self.output_type, result)  # confirmed => no confidence (R4)
        return result

    # -- ENRICHMENT ---------------------------------------------------------

    def enrich(self, entity: Entity, *, evidence_id: str) -> EnrichmentResult:
        """ENRICHMENT: attach CTI context to an EXISTING entity. Adds no node/edge.

        Returns attributes to merge into *entity* and Findings describing what is
        known about the indicator elsewhere. Never creates entities or relationships.
        """
        bundles = self._query_all(entity.entity_type, entity.value)
        matched = {name: b for name, b in bundles.items() if b.get("objects")}
        if not matched:
            return EnrichmentResult(
                attributes={"cti_matched": False, "cti_sources_queried": sorted(bundles)}
            )
        techniques, actors, campaigns = self._collect_context(matched)
        attributes: dict[str, Any] = {
            "cti_matched": True,
            "cti_sources": sorted(matched),
            "cti_associated_actors": sorted(actors),
            "cti_related_campaigns": sorted(campaigns),
            "cti_related_techniques": sorted(techniques),
        }
        first_seen = self._earliest_seen(matched)
        if first_seen is not None:
            attributes["cti_first_seen"] = first_seen
        finding = self._enrichment_finding(
            entity, sorted(matched), actors, campaigns, techniques, evidence_id
        )
        return EnrichmentResult(attributes=attributes, findings=(finding,))

    # -- helpers ------------------------------------------------------------

    def _query_all(self, entity_type: EntityType, value: str) -> dict[str, dict[str, Any]]:
        """Query every configured source (cached); OpenCTI's absence is not an error."""
        return {source.name: source.query(entity_type.value, value) for source in self._sources}

    def _collect_context(
        self, matched: dict[str, dict[str, Any]]
    ) -> tuple[set[str], set[str], set[str]]:
        techniques: set[str] = set()
        actors: set[str] = set()
        campaigns: set[str] = set()
        for bundle in matched.values():
            mapped, _ = map_bundle(bundle)
            for candidate in mapped:
                if candidate.entity_type is EntityType.MITRE_TECHNIQUE:
                    techniques.add(candidate.value)
                elif candidate.entity_type is EntityType.THREAT_ACTOR:
                    actors.add(candidate.value)
                elif candidate.entity_type is EntityType.CAMPAIGN:
                    campaigns.add(candidate.value)
        return techniques, actors, campaigns

    def _earliest_seen(self, matched: dict[str, dict[str, Any]]) -> str | None:
        seen: list[str] = []
        for bundle in matched.values():
            for obj in bundle.get("objects", []) or []:
                if isinstance(obj, dict):
                    for key in ("valid_from", "first_seen", "created"):
                        value = obj.get(key)
                        if isinstance(value, str) and value:
                            seen.append(value)
        return min(seen) if seen else None

    def _match_finding(
        self,
        evidence: Evidence,
        entity_type: EntityType,
        value: str,
        sources: list[str],
        actors: set[str],
        campaigns: set[str],
        techniques: set[str],
        when: datetime,
    ) -> Finding:
        context = self._context_clause(actors, campaigns, techniques)
        summary = (
            f"{entity_type.value} {value!r} matches CTI source(s) {sources}. {_NOT_MALICIOUS}"
            f"{context}"
        )
        return Finding.model_validate(
            {
                "summary": summary,
                "timestamp": when,
                "evidence_id": evidence.evidence_id,
                "module_id": self.module_id,
                "output_type": "confirmed",
            }
        )

    def _sigma_finding(self, evidence: Evidence, techniques: list[str], when: datetime) -> Finding:
        summary = (
            f"Ingested Sigma content references MITRE ATT&CK techniques {techniques}. "
            "These are the techniques the rule is designed to detect (reference context), "
            "NOT techniques observed in this case — they are recorded here, not as case entities."
        )
        return Finding.model_validate(
            {
                "summary": summary,
                "timestamp": when,
                "evidence_id": evidence.evidence_id,
                "module_id": self.module_id,
                "output_type": "confirmed",
            }
        )

    def _enrichment_finding(
        self,
        entity: Entity,
        sources: list[str],
        actors: set[str],
        campaigns: set[str],
        techniques: set[str],
        evidence_id: str,
    ) -> Finding:
        context = self._context_clause(actors, campaigns, techniques)
        summary = (
            f"Enrichment for {entity.entity_type.value} {entity.value!r}: recorded in CTI "
            f"source(s) {sources}. This is context about what is known of this indicator "
            f"ELSEWHERE, not evidence observed in this case.{context}"
        )
        return Finding.model_validate(
            {
                "summary": summary,
                "timestamp": datetime.now(UTC),
                "evidence_id": evidence_id,
                "module_id": self.module_id,
                "output_type": "confirmed",
            }
        )

    @staticmethod
    def _context_clause(actors: set[str], campaigns: set[str], techniques: set[str]) -> str:
        parts = []
        if actors:
            parts.append(f"associated actors (per CTI, other incidents): {sorted(actors)}")
        if campaigns:
            parts.append(f"related campaigns: {sorted(campaigns)}")
        if techniques:
            parts.append(
                f"associated MITRE techniques (elsewhere, not observed here): {sorted(techniques)}"
            )
        return f" Context — {'; '.join(parts)}." if parts else ""


def build_module() -> CtiModule:
    """Zero-argument factory for registry discovery (entry point ``qaif.modules``)."""
    return CtiModule(CtiConfig.from_env())
