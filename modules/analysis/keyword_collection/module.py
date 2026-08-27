"""The keyword-collection module — ``analysis.keyword_collection``, probabilistic.

A FAN-OUT ORCHESTRATOR (unit C3, ENVIRONMENT.md §16). Given a keyword (a threat-actor name,
malware family, campaign, or victim-org name), it queries the QAIF connectors that support
keyword search, merges their hits into ONE collection under ONE custody record, and emits the
results as probabilistic LEADS that join the single case graph.

**It does not touch the open web.** It calls ONLY the source backends QAIF already has keyed
connectors for — Ransomware.live (darkweb static mirror), OTX ``/search/pulses``, MalwareBazaar
``get_siginfo`` — reusing their HTTP clients, rate-limiters, caches, IPv4 pins and field
mappings. It writes no API client, scrapes no page, and constructs no arbitrary URL. There is
therefore no autonomous open-web access to gate (preserving D2/R5/R6); there is no open-web
access at all.

Two connectors QAIF has but that are NOT keyword-searchable on the current free tier —
VirusTotal (keyword search is paid) and Shodan (host search costs credits) — are recorded as
explicit *excluded-with-reason* findings, never silently skipped (the same omission-visibility
discipline as the IOC exclusion log, mixer suppression, and Etherscan truncation).

Everything is **probabilistic** (R4): a keyword match is a lead, not proof of relevance, so
every entity, relationship, and finding carries a conservative confidence and lands in the
probabilistic tier with a ``method_description`` (which source, what query) and ``limitations``
(a match is not relevance; results are leads to triage; coverage is limited to keyword-searchable
free-tier sources). A source returning zero hits is a finding ("no results from X"), not silence.
"""

from __future__ import annotations

import json
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path

from core.contracts import (
    Entity,
    EntityType,
    Evidence,
    Finding,
    ModuleError,
    ModuleResult,
    OutputType,
    Relationship,
    RelationshipType,
    normalize_value,
    validate_result,
)
from modules.analysis.classifier.config import ClassifierConfig
from modules.analysis.classifier.sources import MalwareBazaarSource
from modules.analysis.crypto.cache import RateLimiter
from modules.analysis.crypto.errors import DataSourceError
from modules.analysis.crypto.http import JsonHttpClient
from modules.analysis.osint.config import OsintConfig
from modules.analysis.osint.sources import OtxSource
from modules.ingestion.darkweb.config import DarkwebConfig
from modules.ingestion.darkweb.module import DarkwebModule

from .config import KeywordCollectionConfig
from .errors import KeywordReferenceError
from .sources import (
    EXCLUDED_SOURCES,
    EntitySpec,
    KeywordHit,
    KeywordSearchSource,
    MalwareBazaarSearch,
    OtxPulseSearch,
    RansomwareLiveSearch,
    RelationshipSpec,
)

_MODULE_ID = "analysis.keyword_collection"
_MODULE_VERSION = "1.0.0"
_OUTPUT_TYPE: OutputType = "probabilistic"

# Progress callback: (message, percent). Optional — only the Celery task wires it.
ProgressCallback = Callable[[str, int], None]

# Evidence/reference types this module accepts: a free-text KEYWORD search input, deliberately
# distinct from an exact-indicator input (an IP/domain/hash goes to the osint/classifier modules).
_KEYWORD_TYPES = frozenset(
    {
        "keyword",
        "keyword-search",
        "keyword-collection",
        "search-term",
        "search",
        "free-text",
        "freetext",
        "osint-keyword",
        "threat-keyword",
    }
)

_LIMITATIONS = (
    "A keyword match is NOT proof of relevance: every item here is a LEAD to triage, not a "
    "confirmed fact. A hit means a source's record mentions the keyword, not that it pertains to "
    "this case; the same keyword can match unrelated actors, families, or victims. Coverage is "
    "limited to the keyword-searchable free-tier connectors QAIF already has (Ransomware.live, "
    "OTX, MalwareBazaar); connectors not keyword-searchable on the current tier (VirusTotal, "
    "Shodan) are recorded as excluded, not consulted, so this collection is not exhaustive. This "
    "is an ingestion fan-out over existing keyed connectors — it does not crawl or scrape the "
    "open web."
)


@dataclass
class _EntityAgg:
    """One deduplicated entity accumulating the sources that returned it and its merged attrs."""

    entity_type: EntityType
    value: str
    attributes: dict[str, object]
    sources: set[str] = field(default_factory=set)


class _Collection:
    """Merges hits from every source into ONE deduplicated entity/relationship set.

    The same §5 node seen via two sources (e.g. a ``MalwareFamily`` named by both OTX and
    MalwareBazaar) collapses to one entity carrying BOTH sources in its ``sources`` provenance —
    so a keyword-sourced node correlates with the same node seen elsewhere. Every entity/edge is
    keyed by ``(type, normalized_value)`` and emitted with the one collection confidence.
    """

    def __init__(self) -> None:
        self._entities: dict[tuple[str, str], _EntityAgg] = {}
        self._order: list[tuple[str, str]] = []
        self._edges: list[tuple[RelationshipType, tuple[str, str], tuple[str, str]]] = []

    def add_hit(self, hit: KeywordHit) -> None:
        for spec in hit.entities:
            self._add_entity(spec, hit.source)
        for rel in hit.relationships:
            self._add_edge(rel)

    def _add_entity(self, spec: EntitySpec, source: str) -> tuple[str, str]:
        key = (spec.entity_type.value, normalize_value(spec.entity_type, spec.value))
        agg = self._entities.get(key)
        if agg is None:
            agg = _EntityAgg(spec.entity_type, spec.value, dict(spec.attributes), {source})
            self._entities[key] = agg
            self._order.append(key)
        else:
            # Merge without overwriting: first writer wins per attribute; sources always union.
            for attr_key, attr_value in spec.attributes.items():
                agg.attributes.setdefault(attr_key, attr_value)
            agg.sources.add(source)
        return key

    def _add_edge(self, rel: RelationshipSpec) -> None:
        edge = (
            rel.rel_type,
            (rel.source[0].value, normalize_value(rel.source[0], rel.source[1])),
            (rel.target[0].value, normalize_value(rel.target[0], rel.target[1])),
        )
        if edge not in self._edges:
            self._edges.append(edge)

    def build(
        self, now: datetime, confidence: float, module_id: str, evidence_id: str
    ) -> tuple[list[Entity], list[Relationship]]:
        by_key: dict[tuple[str, str], Entity] = {}
        entities: list[Entity] = []
        for key in self._order:
            agg = self._entities[key]
            attributes = dict(agg.attributes)
            attributes["sources"] = sorted(agg.sources)
            attributes["lead"] = True  # every keyword hit is a lead, not a confirmed fact
            entity = Entity.model_validate(
                {
                    "entity_type": agg.entity_type,
                    "value": agg.value,
                    "first_seen": now,
                    "last_seen": now,
                    "source_module": module_id,
                    "confidence": confidence,
                    "attributes": attributes,
                }
            )
            by_key[key] = entity
            entities.append(entity)
        relationships = [
            Relationship.model_validate(
                {
                    "source": by_key[source_key],
                    "target": by_key[target_key],
                    "relationship_type": rel_type,
                    "timestamp": now,
                    "confidence": confidence,
                    "source_module": module_id,
                    "evidence_id": evidence_id,
                }
            )
            for rel_type, source_key, target_key in self._edges
            if source_key in by_key and target_key in by_key
        ]
        return entities, relationships


class KeywordCollectionModule:
    """Keyword fan-out over existing keyed connectors — probabilistic leads (§4)."""

    module_id: str = _MODULE_ID
    module_version: str = _MODULE_VERSION
    output_type: OutputType = _OUTPUT_TYPE

    def __init__(
        self,
        config: KeywordCollectionConfig,
        *,
        sources: Sequence[KeywordSearchSource] | None = None,
    ) -> None:
        self._config = config
        # Injected sources are used verbatim (unit tests). Real adapters over the reused backends
        # are built lazily so importing this module opens no connection.
        self._sources = list(sources) if sources is not None else None

    def supports(self, evidence: Evidence) -> bool:
        """Gate on a free-text keyword-search input (distinct from an exact-indicator input)."""
        return evidence.evidence_type.strip().lower() in _KEYWORD_TYPES

    def analyze(
        self,
        evidence: Evidence,
        workdir: Path,
        progress: ProgressCallback | None = None,
    ) -> ModuleResult:
        """Fan the keyword out to the searchable sources and merge hits into one collection.

        Reads the keyword from the case reference (R1), queries each keyword-searchable connector
        (sequentially, so each connector's own rate-limiter stays authoritative), merges every
        hit into one deduplicated entity/relationship set under the single input ``evidence_id``
        (the one custody unit), and emits probabilistic findings: a collection/custody summary,
        a per-source hits-or-"no results" finding, an excluded-with-reason finding for each
        non-keyword-searchable connector, and a ModuleError for any source that failed. Emits no
        artifacts.
        """
        keyword = self._parse_reference(evidence)
        sources = self._searchable_sources()
        now = datetime.now(UTC)
        collection = _Collection()
        per_source_hits: dict[str, list[KeywordHit]] = {}
        errors: dict[str, str] = {}

        total = len(sources)
        for index, source in enumerate(sources):
            if progress is not None:
                progress(
                    f"searching {source.source_name} for {keyword!r}", int(index / total * 100)
                )
            hits, error = self._search(source, keyword)
            if error is not None:
                errors[source.source_name] = error
                continue
            per_source_hits[source.source_name] = hits
            for hit in hits:
                collection.add_hit(hit)
        if progress is not None:
            progress("merging collection", 100)

        entities, relationships = collection.build(
            now, self._config.hit_confidence, self.module_id, evidence.evidence_id
        )
        findings = self._build_findings(keyword, sources, per_source_hits, errors, now, evidence)
        module_errors = self._build_errors(evidence, errors)
        result = ModuleResult(
            output_type=self.output_type,
            entities=entities,
            relationships=relationships,
            findings=findings,
            errors=module_errors,
        )
        validate_result(self.output_type, result)  # probabilistic => confidence required (R4)
        return result

    # -- reference parsing ---------------------------------------------------

    def _parse_reference(self, evidence: Evidence) -> str:
        """Resolve the free-text keyword from the evidence reference (R1)."""
        path = evidence.copy_path
        if not path.is_file():
            raise KeywordReferenceError(
                "keyword reference file is missing; expected a free-text keyword"
            )
        text = path.read_text(encoding="utf-8", errors="replace").strip()
        if not text:
            raise KeywordReferenceError("keyword reference is empty; expected a free-text keyword")
        try:
            payload = json.loads(text)
        except json.JSONDecodeError:
            return text
        if isinstance(payload, dict):
            for key in ("keyword", "term", "query", "q"):
                value = payload.get(key)
                if isinstance(value, str) and value.strip():
                    return value.strip()
            raise KeywordReferenceError("keyword reference JSON names no keyword")
        if isinstance(payload, str) and payload.strip():
            return payload.strip()
        raise KeywordReferenceError("keyword reference did not resolve to a keyword string")

    # -- source wiring -------------------------------------------------------

    def _searchable_sources(self) -> list[KeywordSearchSource]:
        if self._sources is not None:
            return self._sources
        return self._build_real_sources()

    def _build_real_sources(self) -> list[KeywordSearchSource]:
        """Wire the three real adapters over the reused module backends (no network at build)."""
        darkweb = DarkwebModule(DarkwebConfig.from_env())
        ransomwarelive = RansomwareLiveSearch(darkweb, self._config.max_hits_per_source)

        osint_config = OsintConfig.from_env()
        otx_backend = OtxSource(
            osint_config.otx_url,
            JsonHttpClient(
                osint_config.timeout_seconds,
                RateLimiter(osint_config.min_interval_seconds),
                max_retries=osint_config.max_retries,
            ),
            osint_config.otx_api_key,
        )
        otx = OtxPulseSearch(
            otx_backend, self._config.max_hits_per_source, self._config.otx_search_limit
        )

        classifier_config = ClassifierConfig.from_env()
        malwarebazaar_backend = MalwareBazaarSource(
            classifier_config.malwarebazaar_url,
            JsonHttpClient(
                classifier_config.timeout_seconds,
                RateLimiter(classifier_config.malwarebazaar_min_interval_seconds),
                max_retries=classifier_config.max_retries,
            ),
            classifier_config.malwarebazaar_api_key,
        )
        malwarebazaar = MalwareBazaarSearch(
            malwarebazaar_backend, self._config.malwarebazaar_search_limit
        )
        return [ransomwarelive, otx, malwarebazaar]

    def _search(
        self, source: KeywordSearchSource, keyword: str
    ) -> tuple[list[KeywordHit], str | None]:
        """Search *source*, returning ``(hits, None)`` or ``([], error_message)``.

        Only the declared :class:`DataSourceError` (missing key, throttle, transport) is caught,
        so a source that could not be searched is surfaced as a ModuleError plus a finding —
        never silently dropped, and never losing another source's hits.
        """
        try:
            return source.search(keyword), None
        except DataSourceError as exc:
            return [], str(exc)

    # -- findings & errors ---------------------------------------------------

    def _build_findings(
        self,
        keyword: str,
        sources: list[KeywordSearchSource],
        per_source_hits: dict[str, list[KeywordHit]],
        errors: dict[str, str],
        now: datetime,
        evidence: Evidence,
    ) -> list[Finding]:
        findings: list[Finding] = [self._collection_finding(keyword, sources, now, evidence)]
        for source in sources:
            name = source.source_name
            if name in errors:
                findings.append(
                    self._source_error_finding(name, keyword, errors[name], now, evidence)
                )
            else:
                findings.append(
                    self._source_hits_finding(
                        name, keyword, per_source_hits.get(name, []), now, evidence
                    )
                )
        for name, reason in EXCLUDED_SOURCES:
            findings.append(self._excluded_finding(name, reason, keyword, now, evidence))
        return findings

    def _collection_finding(
        self,
        keyword: str,
        sources: list[KeywordSearchSource],
        now: datetime,
        evidence: Evidence,
    ) -> Finding:
        queried = ", ".join(s.source_name for s in sources)
        excluded = ", ".join(name for name, _reason in EXCLUDED_SOURCES)
        return self._finding(
            summary=(
                f"Keyword collection for {keyword!r}: ONE evidence-gathering action fanned out to "
                f"{len(sources)} keyword-searchable connector(s) [{queried}] at {now.isoformat()}; "
                f"{len(EXCLUDED_SOURCES)} connector(s) excluded as not keyword-searchable on the "
                f"current tier [{excluded}]. Every hit below is custodied under this single "
                f"collection (evidence_id {evidence.evidence_id}). These are leads to triage, not "
                f"confirmed evidence."
            ),
            when=now,
            evidence=evidence,
            method=(
                "Fan-out orchestration over EXISTING keyed connectors — Ransomware.live victim "
                "keyword search (static mirror), OTX GET /search/pulses, and MalwareBazaar "
                "get_siginfo (family/signature search). No open-web crawl, no page scrape, no new "
                "API client; each connector's own rate-limiter and cache are reused."
            ),
        )

    def _source_hits_finding(
        self,
        source: str,
        keyword: str,
        hits: list[KeywordHit],
        now: datetime,
        evidence: Evidence,
    ) -> Finding:
        if not hits:
            summary = (
                f"No results from {source} for keyword {keyword!r}. This connector was queried and "
                f"returned nothing — a recorded coverage fact, not silence, and not proof the "
                f"keyword is irrelevant."
            )
        else:
            titles = ", ".join(repr(h.title) for h in hits[:10])
            more = " …" if len(hits) > 10 else ""
            summary = (
                f"{source} returned {len(hits)} hit(s) for keyword {keyword!r}: {titles}{more}. "
                f"Each is a LEAD carrying {source} provenance — a keyword match, not confirmed "
                f"relevance to this case."
            )
        return self._finding(
            summary=summary,
            when=now,
            evidence=evidence,
            method=(
                f"{source} keyword search via its existing keyed connector; hits merged into the "
                f"single collection with per-source provenance recorded on every entity."
            ),
        )

    def _source_error_finding(
        self, source: str, keyword: str, error: str, now: datetime, evidence: Evidence
    ) -> Finding:
        return self._finding(
            summary=(
                f"{source} could NOT be searched for keyword {keyword!r}: {error}. Its results are "
                f"unavailable for this collection — its absence here is a recorded coverage gap, "
                f"not evidence either way."
            ),
            when=now,
            evidence=evidence,
            method=(
                f"{source} keyword search via its existing keyed connector; the failure is "
                f"surfaced (never swallowed) and does not lose the other sources' hits."
            ),
        )

    def _excluded_finding(
        self, source: str, reason: str, keyword: str, now: datetime, evidence: Evidence
    ) -> Finding:
        return self._finding(
            summary=(
                f"{source} not keyword-searchable on current tier — excluded from this collection "
                f"for keyword {keyword!r}: {reason}. Recorded so the investigator sees which "
                f"connectors were NOT consulted and why (coverage is not exhaustive)."
            ),
            when=now,
            evidence=evidence,
            method=(
                f"{source} is a known QAIF connector but exposes no free-tier keyword search, so "
                f"it was deliberately not queried; the omission is made explicit, never silent."
            ),
        )

    def _build_errors(self, evidence: Evidence, errors: dict[str, str]) -> list[ModuleError]:
        return [
            ModuleError(
                message=f"{source} keyword search failed: {message}",
                module_id=self.module_id,
                evidence_id=evidence.evidence_id,
            )
            for source, message in errors.items()
        ]

    def _finding(self, *, summary: str, when: datetime, evidence: Evidence, method: str) -> Finding:
        return Finding.model_validate(
            {
                "summary": summary,
                "timestamp": when,
                "evidence_id": evidence.evidence_id,
                "module_id": self.module_id,
                "output_type": "probabilistic",
                "confidence": self._config.hit_confidence,
                "method_description": method,
                "limitations": _LIMITATIONS,
            }
        )


def build_module() -> KeywordCollectionModule:
    """Zero-argument factory for registry discovery (entry point ``qaif.modules``)."""
    return KeywordCollectionModule(KeywordCollectionConfig.from_env())
