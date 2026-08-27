"""The passive-OSINT enrichment module — ``analysis.osint``, probabilistic.

Given an indicator (an IP address or a domain) named by a case reference, this module asks
four PASSIVE threat-intel sources what they *already know* about it and aggregates the
answers into enrichment that joins the single case graph:

* The indicator itself as its canonical :class:`~core.contracts.EntityType` — ``IP`` or
  ``Domain`` (reusing the shared normalization; no local type is invented).
* **Anonymizer status** — the headline forensic signal — as structured attributes on the IP
  (``vpn`` / ``proxy`` / ``tor``), EACH tagged with which source asserted it and scored by
  source agreement (two sources agree → higher; one → lower; they contradict → BOTH recorded,
  the contradiction stated as a limitation). This is the classifier's confidence-from-agreement
  pattern applied to anonymizer flags.
* **Reputation** (AbuseIPDB abuse score, IPQS fraud score) and **exposed services** (Shodan
  open ports) as findings, each naming its source — exposure is reported as *what is exposed*,
  never as a claim the host is compromised.
* **Threat-intel associations** (AlienVault OTX pulses) as findings; a malware family named by
  a pulse becomes a ``MalwareFamily`` entity linked ``indicator --ASSOCIATED_WITH--> family``.
* For a domain, Shodan's ``/dns/resolve`` yields ``Domain --RESOLVED_TO--> IP`` (reusing the
  existing ``RESOLVED_TO`` relationship type rather than adding a near-duplicate ``RESOLVES_TO``).

**This module actively probes nothing (R9).** Every source is a READ/LOOKUP against data the
service already collected; no endpoint that writes, submits, reports, or scans the target is
ever called.

Everything is **probabilistic** (R4): every entity, relationship, and finding carries a
confidence, and each finding lands in the probabilistic tier with a non-empty
``method_description`` and ``limitations``. A source returning "no data" (Shodan 404, OTX no
pulses, AbuseIPDB no reports, IPQS credits exhausted) is an EXPLICIT finding — the investigator
sees which sources were consulted and which had nothing, which is itself evidence. No
anonymizer/reputation conclusion is ever asserted without naming its source, and every
inference is about the indicator, never about a person.
"""

from __future__ import annotations

import ipaddress
import json
from collections.abc import Iterable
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
from modules.analysis.crypto.cache import RateLimiter, ResponseCache
from modules.analysis.crypto.errors import DataSourceError
from modules.analysis.crypto.http import JsonHttpClient

from .config import OsintConfig
from .errors import OsintReferenceError
from .sources import (
    ANONYMIZER_KINDS,
    AbuseIpdbSource,
    AnonymizerAssertion,
    CachingOsintSource,
    IndicatorKind,
    IpQualityScoreSource,
    OsintObservation,
    OsintSource,
    OtxSource,
    ShodanSource,
)

_MODULE_ID = "analysis.osint"
_MODULE_VERSION = "1.0.0"
_OUTPUT_TYPE: OutputType = "probabilistic"

# Evidence/reference types this module accepts.
_IP_TYPES = frozenset({"ip", "ip-address", "ipaddress", "ipv4", "ipv6", "indicator-ip", "ioc-ip"})
_DOMAIN_TYPES = frozenset({"domain", "hostname", "fqdn", "indicator-domain", "ioc-domain"})
# A generic indicator whose kind (IP vs domain) is auto-detected from the value.
_GENERIC_TYPES = frozenset({"indicator", "ioc", "osint", "osint-indicator", "network-indicator"})
_SUPPORTED_TYPES = _IP_TYPES | _DOMAIN_TYPES | _GENERIC_TYPES

# The single limitations statement carried by every finding (R4). Some findings append a
# concrete disagreement so an omission or a contradiction is never inferred away.
_LIMITATIONS = (
    "This is a probabilistic aggregation of PASSIVE third-party threat-intel lookups, not "
    "confirmed evidence and not an active scan of the target. Every conclusion is a NAMED "
    "source's opinion reported verbatim: an anonymizer flag, an abuse/fraud score, or a "
    "community-feed association. Sources use unstandardized signals and can disagree; a source "
    "having NO data is an absence of a record, not proof of innocence, and exposed services are "
    "what is reachable, not proof of compromise. Every inference is about the INDICATOR (an IP "
    "or domain), never about a person: an anonymizer verdict such as vpn/proxy/tor identifies "
    "routing, not an individual, and cannot attribute conduct to anyone. Confidence reflects "
    "only how many sources agree."
)


@dataclass(frozen=True)
class OsintRequest:
    """A parsed case reference: which indicator to enrich, and of which kind."""

    kind: IndicatorKind
    value: str


@dataclass
class _AnonKind:
    """The aggregated verdict for one anonymizer flavour across all sources that asserted it."""

    kind: str
    value: bool
    confidence: float
    agreement: str
    asserted_by: dict[str, bool] = field(default_factory=dict)
    bases: dict[str, str] = field(default_factory=dict)


class OsintModule:
    """Passive-OSINT indicator enrichment by source aggregation — probabilistic (§4)."""

    module_id: str = _MODULE_ID
    module_version: str = _MODULE_VERSION
    output_type: OutputType = _OUTPUT_TYPE

    def __init__(
        self,
        config: OsintConfig,
        *,
        shodan_source: OsintSource | None = None,
        otx_source: OsintSource | None = None,
        abuseipdb_source: OsintSource | None = None,
        ipqualityscore_source: OsintSource | None = None,
    ) -> None:
        self._config = config
        # Injected sources are used verbatim (unit tests). Real backends are built lazily and
        # wrapped in a cache so a re-run makes zero network calls.
        self._shodan = shodan_source
        self._otx = otx_source
        self._abuseipdb = abuseipdb_source
        self._ipqs = ipqualityscore_source

    def supports(self, evidence: Evidence) -> bool:
        """Gate on an IP-address or domain indicator evidence type."""
        return evidence.evidence_type.strip().lower() in _SUPPORTED_TYPES

    def analyze(self, evidence: Evidence, workdir: Path) -> ModuleResult:
        """Consult the four passive sources for the indicator and emit the enrichment subgraph.

        Resolves the indicator from the case reference (read from the verified copy — R1),
        consults each source that supports the indicator's kind (each cached), and returns
        probabilistic entities, relationships and findings. Emits no artifacts. A source failure
        is surfaced as a ModuleError plus a finding, never swallowed, and never loses another
        source's result.
        """
        request = self._parse_reference(evidence)
        sources = self._sources_for(request.kind)
        observations: dict[str, OsintObservation] = {}
        errors: dict[str, str] = {}
        for source in sources:
            obs, err = self._consult(source, request)
            if obs is not None:
                observations[source.source_name] = obs
            if err is not None:
                errors[source.source_name] = err

        result = self._to_module_result(request, evidence, sources, observations, errors)
        validate_result(self.output_type, result)  # probabilistic => confidence required (R4)
        return result

    # -- reference parsing ---------------------------------------------------

    def _parse_reference(self, evidence: Evidence) -> OsintRequest:
        """Resolve the indicator (kind + value) from the evidence reference (R1)."""
        evidence_type = evidence.evidence_type.strip().lower()
        raw = self._read_reference(evidence)
        if evidence_type in _IP_TYPES:
            return self._build_ip(raw)
        if evidence_type in _DOMAIN_TYPES:
            return self._build_domain(raw)
        # Generic indicator: auto-detect the kind from the value itself.
        if self._is_ip(raw):
            return self._build_ip(raw)
        return self._build_domain(raw)

    def _read_reference(self, evidence: Evidence) -> str:
        path = evidence.copy_path
        if not path.is_file():
            raise OsintReferenceError(
                "osint reference file is missing; expected an IP address or domain"
            )
        text = path.read_text(encoding="utf-8", errors="replace").strip()
        if not text:
            raise OsintReferenceError("osint reference is empty; expected an IP address or domain")
        try:
            payload = json.loads(text)
        except json.JSONDecodeError:
            return text.split()[0]
        if isinstance(payload, dict):
            for key in ("indicator", "ip", "domain", "host", "value"):
                value = payload.get(key)
                if isinstance(value, str) and value.strip():
                    return value.strip()
            raise OsintReferenceError("osint reference JSON names no indicator")
        if isinstance(payload, str) and payload.strip():
            return payload.strip()
        return text.split()[0]

    @staticmethod
    def _is_ip(value: str) -> bool:
        try:
            ipaddress.ip_address(value.strip())
        except ValueError:
            return False
        return True

    def _build_ip(self, value: str) -> OsintRequest:
        candidate = value.strip()
        if not self._is_ip(candidate):
            raise OsintReferenceError(f"{candidate!r} is not a valid IP address")
        return OsintRequest(kind="ip", value=normalize_value(EntityType.IP, candidate))

    def _build_domain(self, value: str) -> OsintRequest:
        candidate = value.strip()
        if not candidate or self._is_ip(candidate) or "." not in candidate:
            raise OsintReferenceError(f"{candidate!r} is not a valid domain indicator")
        return OsintRequest(kind="domain", value=normalize_value(EntityType.DOMAIN, candidate))

    # -- source wiring -------------------------------------------------------

    def _sources_for(self, kind: IndicatorKind) -> list[OsintSource]:
        """The ordered sources that support *kind* (IP: all four; domain: Shodan + OTX)."""
        supports = "supports_ip" if kind == "ip" else "supports_domain"
        return [s for s in self._all_sources() if getattr(s, supports)]

    def _all_sources(self) -> list[OsintSource]:
        return [
            self._shodan_source(),
            self._otx_source(),
            self._abuseipdb_source(),
            self._ipqs_source(),
        ]

    def _consult(
        self, source: OsintSource, request: OsintRequest
    ) -> tuple[OsintObservation | None, str | None]:
        """Look the indicator up, returning ``(observation, None)`` or ``(None, error)``.

        Only the declared :class:`DataSourceError` (throttle, transport, or a non-recoverable
        source status) is caught, so a source that could not be consulted is visible as a
        ModuleError plus a finding — never silently dropped, and never losing another source's
        result.
        """
        try:
            return source.lookup(request.kind, request.value), None
        except DataSourceError as exc:
            return None, str(exc)

    def _shodan_source(self) -> OsintSource:
        if self._shodan is not None:
            return self._shodan
        return self._build_shodan()

    def _otx_source(self) -> OsintSource:
        if self._otx is not None:
            return self._otx
        return self._build_otx()

    def _abuseipdb_source(self) -> OsintSource:
        if self._abuseipdb is not None:
            return self._abuseipdb
        return self._build_abuseipdb()

    def _ipqs_source(self) -> OsintSource:
        if self._ipqs is not None:
            return self._ipqs
        return self._build_ipqs()

    def _http(self) -> JsonHttpClient:  # pragma: no cover - real backend construction
        return JsonHttpClient(
            self._config.timeout_seconds,
            RateLimiter(self._config.min_interval_seconds),
            max_retries=self._config.max_retries,
        )

    def _cache(self) -> ResponseCache:  # pragma: no cover - real backend construction
        directory = self._config.cache_dir or (Path.home() / ".cache" / "qaif-osint")
        return ResponseCache(directory, self._config.cache_ttl_seconds)

    def _build_shodan(self) -> OsintSource:  # pragma: no cover - real backend
        backend = ShodanSource(self._config.shodan_url, self._http(), self._config.shodan_api_key)
        return CachingOsintSource(backend, self._cache())

    def _build_otx(self) -> OsintSource:  # pragma: no cover - real backend
        backend = OtxSource(self._config.otx_url, self._http(), self._config.otx_api_key)
        return CachingOsintSource(backend, self._cache())

    def _build_abuseipdb(self) -> OsintSource:  # pragma: no cover - real backend
        backend = AbuseIpdbSource(
            self._config.abuseipdb_url,
            self._http(),
            self._config.abuseipdb_api_key,
            self._config.abuseipdb_max_age_days,
        )
        return CachingOsintSource(backend, self._cache())

    def _build_ipqs(self) -> OsintSource:  # pragma: no cover - real backend
        backend = IpQualityScoreSource(
            self._config.ipqualityscore_url, self._http(), self._config.ipqualityscore_api_key
        )
        return CachingOsintSource(backend, self._cache())

    # -- mapping to the case graph -------------------------------------------

    def _to_module_result(
        self,
        request: OsintRequest,
        evidence: Evidence,
        sources: list[OsintSource],
        observations: dict[str, OsintObservation],
        errors: dict[str, str],
    ) -> ModuleResult:
        now = datetime.now(UTC)
        present = [name for name, obs in observations.items() if obs.present]
        anon = self._aggregate_anonymizer(observations.values())

        indicator = self._indicator_entity(request, sources, present, observations, anon, now)
        entities: list[Entity] = [indicator]
        relationships: list[Relationship] = []

        # Domain -> resolved IP (Shodan /dns/resolve), reusing the existing RESOLVED_TO edge.
        for ip in self._resolved_ips(observations):
            ip_entity = self._ip_entity(ip, now)
            entities.append(ip_entity)
            relationships.append(self._resolved_to(indicator, ip_entity, evidence, now))

        # OTX pulse -> MalwareFamily entity + indicator --ASSOCIATED_WITH--> family.
        for family in self._family_names(observations):
            family_entity = self._family_entity(family, now)
            entities.append(family_entity)
            relationships.append(self._associated_with(indicator, family_entity, evidence, now))

        findings = self._build_findings(
            request, evidence, sources, observations, errors, anon, present, now
        )
        module_errors = self._build_errors(evidence, errors)
        return ModuleResult(
            output_type=self.output_type,
            entities=entities,
            relationships=relationships,
            findings=findings,
            errors=module_errors,
        )

    # -- anonymizer aggregation (confidence from source agreement) -----------

    def _aggregate_anonymizer(
        self, observations: Iterable[OsintObservation]
    ) -> dict[str, _AnonKind]:
        """Aggregate every source's anonymizer assertions per flavour into a scored verdict.

        For each of vpn/proxy/tor, collect which sources asserted it and how: two+ sources
        agreeing raises confidence, one lowers it, and a contradiction (one true, one false)
        records BOTH at the disagreement score with the contradiction flagged. This is the
        classifier's confidence-from-agreement rule applied to anonymizer flags.
        """
        by_kind: dict[str, list[AnonymizerAssertion]] = {k: [] for k in ANONYMIZER_KINDS}
        for obs in observations:
            for assertion in obs.anonymizer:
                by_kind.setdefault(assertion.kind, []).append(assertion)
        result: dict[str, _AnonKind] = {}
        for kind, asserts in by_kind.items():
            if not asserts:
                continue
            result[kind] = self._score_anonymizer(kind, asserts)
        return result

    def _score_anonymizer(self, kind: str, asserts: list[AnonymizerAssertion]) -> _AnonKind:
        asserted_by = {a.source: a.value for a in asserts}
        bases = {a.source: a.basis for a in asserts}
        trues = [s for s, v in asserted_by.items() if v]
        falses = [s for s, v in asserted_by.items() if not v]
        if trues and falses:
            return _AnonKind(
                kind, True, self._config.disagreement_confidence, "disagreement", asserted_by, bases
            )
        if len(trues) >= 2:
            return _AnonKind(
                kind, True, self._config.agreement_confidence, "multi-source", asserted_by, bases
            )
        if len(trues) == 1:
            return _AnonKind(
                kind,
                True,
                self._config.single_source_confidence,
                "single-source",
                asserted_by,
                bases,
            )
        # Only negatives: the sources agree this is NOT that kind of anonymizer.
        agreement = "multi-source" if len(falses) >= 2 else "single-source"
        confidence = (
            self._config.agreement_confidence
            if len(falses) >= 2
            else self._config.single_source_confidence
        )
        return _AnonKind(kind, False, confidence, agreement, asserted_by, bases)

    # -- entities ------------------------------------------------------------

    def _indicator_entity(
        self,
        request: OsintRequest,
        sources: list[OsintSource],
        present: list[str],
        observations: dict[str, OsintObservation],
        anon: dict[str, _AnonKind],
        now: datetime,
    ) -> Entity:
        entity_type = EntityType.IP if request.kind == "ip" else EntityType.DOMAIN
        attributes: dict[str, object] = {
            "indicator_kind": request.kind,
            "consulted_sources": [s.source_name for s in sources],
            "sources_with_data": present,
            "anonymizer": {
                kind: {
                    "value": ak.value,
                    "confidence": ak.confidence,
                    "agreement": ak.agreement,
                    "asserted_by": ak.asserted_by,
                    "bases": ak.bases,
                }
                for kind, ak in anon.items()
            },
            "reputation": self._reputation_summary(observations),
        }
        shodan = observations.get("Shodan")
        if shodan is not None and shodan.present and request.kind == "ip":
            attributes["open_ports"] = shodan.metadata.get("open_ports", [])
            attributes["exposed_service_count"] = len(shodan.services)
        return Entity.model_validate(
            {
                "entity_type": entity_type,
                "value": request.value,
                "first_seen": now,
                "last_seen": now,
                "source_module": self.module_id,
                # The indicator IDENTITY is certain; the enrichment above is what is
                # probabilistic. indicator_confidence defaults to 1.0 for that reason.
                "confidence": self._config.indicator_confidence,
                "attributes": attributes,
            }
        )

    def _reputation_summary(
        self, observations: dict[str, OsintObservation]
    ) -> list[dict[str, object]]:
        summary: list[dict[str, object]] = []
        for obs in observations.values():
            for signal in obs.reputation:
                summary.append(
                    {
                        "name": signal.name,
                        "value": signal.value,
                        "scale": signal.scale,
                        "source": signal.source,
                    }
                )
        return summary

    def _ip_entity(self, ip: str, now: datetime) -> Entity:
        return Entity.model_validate(
            {
                "entity_type": EntityType.IP,
                "value": ip,
                "first_seen": now,
                "last_seen": now,
                "source_module": self.module_id,
                "confidence": self._config.single_source_confidence,
                "attributes": {"origin": "Shodan /dns/resolve"},
            }
        )

    def _family_entity(self, family: str, now: datetime) -> Entity:
        return Entity.model_validate(
            {
                "entity_type": EntityType.MALWARE_FAMILY,
                "value": family,
                "first_seen": now,
                "last_seen": now,
                "source_module": self.module_id,
                "confidence": self._config.single_source_confidence,
                "attributes": {
                    # Provenance: the family is named by an OTX pulse — never source-less.
                    "assigned_by": ["OTX"],
                    "basis": "AlienVault OTX pulse malware_families",
                },
            }
        )

    def _resolved_to(
        self, domain: Entity, ip: Entity, evidence: Evidence, now: datetime
    ) -> Relationship:
        return Relationship.model_validate(
            {
                "source": domain,
                "target": ip,
                "relationship_type": RelationshipType.RESOLVED_TO,
                "timestamp": now,
                "source_module": self.module_id,
                "evidence_id": evidence.evidence_id,
                "confidence": self._config.single_source_confidence,
            }
        )

    def _associated_with(
        self, indicator: Entity, family: Entity, evidence: Evidence, now: datetime
    ) -> Relationship:
        return Relationship.model_validate(
            {
                "source": indicator,
                "target": family,
                "relationship_type": RelationshipType.ASSOCIATED_WITH,
                "timestamp": now,
                "source_module": self.module_id,
                "evidence_id": evidence.evidence_id,
                "confidence": family.confidence,
            }
        )

    def _resolved_ips(self, observations: dict[str, OsintObservation]) -> list[str]:
        shodan = observations.get("Shodan")
        if shodan is None:
            return []
        return [normalize_value(EntityType.IP, ip) for ip in shodan.resolved_ips]

    def _family_names(self, observations: dict[str, OsintObservation]) -> list[str]:
        otx = observations.get("OTX")
        if otx is None:
            return []
        seen: set[str] = set()
        names: list[str] = []
        for association in otx.associations:
            if association.kind != "malware_family":
                continue
            key = normalize_value(EntityType.MALWARE_FAMILY, association.label)
            if key in seen:
                continue
            seen.add(key)
            names.append(association.label)
        return names

    # -- findings & errors ---------------------------------------------------

    def _build_findings(
        self,
        request: OsintRequest,
        evidence: Evidence,
        sources: list[OsintSource],
        observations: dict[str, OsintObservation],
        errors: dict[str, str],
        anon: dict[str, _AnonKind],
        present: list[str],
        now: datetime,
    ) -> list[Finding]:
        findings: list[Finding] = [self._summary_finding(request, present, now, evidence)]
        findings.append(
            self._shodan_finding(
                request, observations.get("Shodan"), errors.get("Shodan"), now, evidence
            )
        )
        findings.append(
            self._otx_finding(request, observations.get("OTX"), errors.get("OTX"), now, evidence)
        )
        if request.kind == "ip":
            findings.append(
                self._abuseipdb_finding(
                    request, observations.get("AbuseIPDB"), errors.get("AbuseIPDB"), now, evidence
                )
            )
            findings.append(
                self._ipqs_finding(
                    request,
                    observations.get("IPQualityScore"),
                    errors.get("IPQualityScore"),
                    now,
                    evidence,
                )
            )
            if anon:
                findings.append(self._anonymizer_finding(request, anon, now, evidence))
        else:
            findings.append(self._ip_scoped_skip_finding(request, sources, now, evidence))
        return findings

    def _summary_finding(
        self, request: OsintRequest, present: list[str], now: datetime, evidence: Evidence
    ) -> Finding:
        where = ", ".join(present) if present else "no source"
        return self._finding(
            summary=(
                f"Passive OSINT enrichment for {request.kind} {request.value}: data returned by "
                f"{where}. This is a probabilistic aggregation of passive lookups — an indicator, "
                f"not confirmed evidence, and never an active scan of the target."
            ),
            evidence=evidence,
            when=now,
            confidence=self._config.single_source_confidence,
            method=(
                "Consulted four passive sources for what they already know: Shodan host/DNS, "
                "AlienVault OTX pulses, AbuseIPDB /check, and IPQualityScore — lookup endpoints "
                "only, no scan/report/submit endpoint is ever called (R9)."
            ),
        )

    def _shodan_finding(
        self,
        request: OsintRequest,
        obs: OsintObservation | None,
        error: str | None,
        now: datetime,
        evidence: Evidence,
    ) -> Finding:
        if error is not None:
            summary = (
                f"Shodan could NOT be consulted for {request.value}: {error}. This source's "
                f"data is unavailable — its absence here is not evidence either way."
            )
        elif obs is not None and obs.present and request.kind == "ip":
            ports = obs.metadata.get("open_ports") or []
            summary = (
                f"Shodan (passive) reports {len(obs.services)} exposed service(s) on "
                f"{request.value}; open ports {ports}; org={obs.metadata.get('org')!r}, "
                f"asn={obs.metadata.get('asn')!r}. This is what Shodan has already observed "
                f"exposed — NOT a claim the host is compromised, and NOT an active scan."
            )
        elif obs is not None and obs.present and request.kind == "domain":
            summary = (
                f"Shodan (passive) resolved {request.value} to {', '.join(obs.resolved_ips)} via "
                f"/dns/resolve (a cached DNS read, not an active probe)."
            )
        else:
            summary = (
                f"Shodan has no passive data for {request.value} "
                f"(status={obs.status if obs else 'no_data'}). A record of absence, not proof "
                f"of anything."
            )
        return self._finding(
            summary=summary,
            evidence=evidence,
            when=now,
            confidence=self._config.single_source_confidence,
            method=(
                "Shodan GET /shodan/host/{ip} (open ports/services, credit-free) and GET "
                "/dns/resolve (domain->IP, credit-free). The key rides in the key= query param "
                "and is redacted from any logged URL. /shodan/host/search, /dns/domain and "
                "/shodan/scan are never called (credits / active packets)."
            ),
        )

    def _otx_finding(
        self,
        request: OsintRequest,
        obs: OsintObservation | None,
        error: str | None,
        now: datetime,
        evidence: Evidence,
    ) -> Finding:
        if error is not None:
            summary = (
                f"AlienVault OTX could NOT be consulted for {request.value}: {error}. This "
                f"source's data is unavailable — its absence here is not evidence either way."
            )
        elif obs is not None and obs.present:
            pulses = [a.label for a in obs.associations if a.kind == "pulse"]
            families = [a.label for a in obs.associations if a.kind == "malware_family"]
            summary = (
                f"AlienVault OTX associates {request.value} with {len(pulses)} pulse(s): "
                f"{pulses[:5]}{' …' if len(pulses) > 5 else ''}"
                f"{f'; malware families {families}' if families else ''}. A community-feed "
                f"association, not confirmed activity."
            )
        else:
            summary = (
                f"AlienVault OTX has no threat-intel pulses for {request.value} "
                f"(status={obs.status if obs else 'no_data'}). A record of absence, not proof "
                f"the indicator is benign."
            )
        return self._finding(
            summary=summary,
            evidence=evidence,
            when=now,
            confidence=self._config.single_source_confidence,
            method=(
                "OTX GET /indicators/{IPv4|domain}/{indicator}/general with the X-OTX-API-KEY "
                "header ALWAYS attached (without it OTX silently returns public-only data). A "
                "404 or a 200 with zero pulses is a 'no data' finding, never an error. Lookup "
                "only; no pulse is created or submitted (R9)."
            ),
        )

    def _abuseipdb_finding(
        self,
        request: OsintRequest,
        obs: OsintObservation | None,
        error: str | None,
        now: datetime,
        evidence: Evidence,
    ) -> Finding:
        if error is not None:
            summary = (
                f"AbuseIPDB could NOT be consulted for {request.value}: {error}. This source's "
                f"data is unavailable — its absence here is not evidence either way."
            )
        elif obs is not None and obs.limitation is not None:
            summary = f"AbuseIPDB limitation for {request.value}: {obs.limitation}"
        elif obs is not None and obs.present:
            score = next(
                (s.value for s in obs.reputation if s.name == "abuse_confidence_score"), None
            )
            reports = obs.metadata.get("total_reports")
            summary = (
                f"AbuseIPDB reports an abuse-confidence score of {score}/100 for {request.value} "
                f"from {reports} community report(s); usageType="
                f"{obs.metadata.get('usage_type')!r}, isp={obs.metadata.get('isp')!r}. A "
                f"community-reported reputation (score/metadata only — no reporter identities)."
            )
        else:
            summary = (
                f"AbuseIPDB returned no reputation for {request.value}. A record of absence, not "
                f"proof of innocence."
            )
        return self._finding(
            summary=summary,
            evidence=evidence,
            when=now,
            confidence=self._config.single_source_confidence,
            method=(
                "AbuseIPDB GET /check?ipAddress=...&maxAgeInDays=N (Key header). Reads "
                "abuseConfidenceScore, totalReports, usageType, isp and isTor — never reporter "
                "PII. HTTP 402 (window beyond tier) is a limitation; /report and /bulk-report "
                "are never called (they would write to the community DB — R9)."
            ),
        )

    def _ipqs_finding(
        self,
        request: OsintRequest,
        obs: OsintObservation | None,
        error: str | None,
        now: datetime,
        evidence: Evidence,
    ) -> Finding:
        if error is not None:
            summary = (
                f"IPQualityScore could NOT be consulted for {request.value}: {error}. This "
                f"source's data is unavailable — its absence here is not evidence either way."
            )
        elif obs is not None and not obs.present:
            summary = (
                f"IPQualityScore is unavailable for {request.value}: {obs.limitation}. IPQS "
                f"answered HTTP 200 with success=false, so NO data was parsed from it — this is a "
                f"visible limitation, not a silent gap and not a data claim."
            )
        elif obs is not None:
            fraud = next((s.value for s in obs.reputation if s.name == "fraud_score"), None)
            flags = {a.kind: a.value for a in obs.anonymizer}
            summary = (
                f"IPQualityScore reports fraud_score {fraud}/100 for {request.value}; "
                f"vpn={flags.get('vpn')}, proxy={flags.get('proxy')}, tor={flags.get('tor')}, "
                f"recent_abuse={obs.metadata.get('recent_abuse')}. A single-source risk opinion."
            )
        else:
            summary = f"IPQualityScore returned no data for {request.value}."
        return self._finding(
            summary=summary,
            evidence=evidence,
            when=now,
            confidence=self._config.single_source_confidence,
            method=(
                "IPQualityScore GET /json/ip/{key}/{ip}. The key is a URL PATH SEGMENT and is "
                "redacted from any logged URL. IPQS returns HTTP 200 even on failure, so the "
                "result is branched on the JSON 'success' field, NEVER the HTTP status: "
                "success=false (e.g. exhausted credits) becomes a visible 'unavailable' "
                "limitation. Blocklist/report endpoints are never called (R9)."
            ),
        )

    def _anonymizer_finding(
        self,
        request: OsintRequest,
        anon: dict[str, _AnonKind],
        now: datetime,
        evidence: Evidence,
    ) -> Finding:
        parts: list[str] = []
        disagreements: list[str] = []
        for kind in ANONYMIZER_KINDS:
            ak = anon.get(kind)
            if ak is None:
                continue
            sources = ", ".join(sorted(ak.asserted_by))
            parts.append(f"{kind}={ak.value} (asserted by {sources}; {ak.agreement})")
            if ak.agreement == "disagreement":
                positives = sorted(s for s, v in ak.asserted_by.items() if v)
                negatives = sorted(s for s, v in ak.asserted_by.items() if not v)
                disagreements.append(
                    f"{kind}: {positives} say true while {negatives} say false — BOTH recorded, "
                    f"neither silently chosen"
                )
        confidence = max(
            (ak.confidence for ak in anon.values()), default=self._config.single_source_confidence
        )
        limitations = _LIMITATIONS
        if disagreements:
            limitations = _LIMITATIONS + " Source disagreement: " + "; ".join(disagreements) + "."
        return self._finding(
            summary=(
                f"Anonymizer assessment for {request.value}: {'; '.join(parts)}. Every assertion "
                f"names its source; this describes the IP's routing (vpn/proxy/tor), NOT any "
                f"person, and attributes conduct to no one."
            ),
            evidence=evidence,
            when=now,
            confidence=confidence,
            method=(
                "Per-flavour aggregation (vpn/proxy/tor) of each source's anonymizer assertion — "
                "IPQualityScore (vpn/proxy/tor) and AbuseIPDB (isTor). Two+ sources agreeing "
                "raises confidence; one lowers it; a contradiction records BOTH at the "
                "disagreement score with the contradiction stated here."
            ),
            limitations=limitations,
        )

    def _ip_scoped_skip_finding(
        self,
        request: OsintRequest,
        sources: list[OsintSource],
        now: datetime,
        evidence: Evidence,
    ) -> Finding:
        consulted = {s.source_name for s in sources}
        skipped = [name for name in ("AbuseIPDB", "IPQualityScore") if name not in consulted]
        return self._finding(
            summary=(
                f"{skipped} are IP-scoped and were NOT consulted for the domain indicator "
                f"{request.value}: their anonymizer/abuse-reputation lookups take an IP. Resolve "
                f"the domain to an IP (see the RESOLVED_TO edge) and enrich that IP to assess "
                f"them. Their omission here is explicit, not a silent gap."
            ),
            evidence=evidence,
            when=now,
            confidence=self._config.single_source_confidence,
            method=(
                "AbuseIPDB /check and IPQS /json/ip both key on an IP address, so a domain "
                "indicator cannot be looked up directly; the omission is surfaced rather than "
                "hidden."
            ),
        )

    def _build_errors(self, evidence: Evidence, errors: dict[str, str]) -> list[ModuleError]:
        return [
            ModuleError(
                message=f"{source} lookup failed: {message}",
                module_id=self.module_id,
                evidence_id=evidence.evidence_id,
            )
            for source, message in errors.items()
        ]

    def _finding(
        self,
        *,
        summary: str,
        evidence: Evidence,
        when: datetime,
        confidence: float,
        method: str,
        limitations: str = _LIMITATIONS,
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


def build_module() -> OsintModule:
    """Zero-argument factory for registry discovery (entry point ``qaif.modules``)."""
    return OsintModule(OsintConfig.from_env())
