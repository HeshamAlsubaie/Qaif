"""The passive-source seam: one normalized observation shape, four swappable backends.

The module is written against :class:`OsintSource` — *indicator -> what this source already
knows about it* — and knows nothing about which API produced the answer. Each backend
normalizes into :class:`OsintObservation`: whether the source *has data* on the indicator,
the anonymizer flags it asserts (each carrying WHICH field/API it read — an assertion with
no source cannot be constructed here), the reputation scores it reports, the services it has
already observed exposed, and the threat-intel it associates.

**Every backend is READ/LOOKUP ONLY (R9).** Each hits exactly one documented lookup endpoint
against data the service already collected; none writes, submits, reports, or actively scans
the target. The forbidden endpoints (``/shodan/scan``, AbuseIPDB ``/report``·``/bulk-report``,
IPQS blocklist/report, OTX pulse-create) are never constructed anywhere in this file.

Four backends:

* :class:`ShodanSource` — ``GET /shodan/host/{ip}`` (open ports / services / org, credit-free)
  and ``GET /dns/resolve`` (domain -> IP, credit-free). It never calls ``/shodan/host/search``
  or ``/dns/domain`` (those cost query credits the free plan lacks) and never ``/shodan/scan``
  (that sends real packets to the target). The key rides in the ``key=`` query param, so any
  error is redacted before it is raised (R7).
* :class:`OtxSource` — AlienVault/LevelBlue OTX ``GET /indicators/{IPv4,domain}/{ind}/general``.
  Auth is the ``X-OTX-API-KEY`` header; sent without it OTX silently returns public-only data,
  so the header is always attached. A 404 (or a 200 with zero pulses) is "OTX has nothing" — a
  finding, not an error.
* :class:`AbuseIpdbSource` — ``GET /check`` (IP only). Reads the abuse-confidence score, report
  count, usage type, ISP and ``isTor`` — never reporter PII. HTTP 402 (``maxAgeInDays`` beyond
  the tier) becomes a limitation, not a crash.
* :class:`IpQualityScoreSource` — ``GET /json/ip/{key}/{ip}`` (IP only). CRITICAL: IPQS answers
  HTTP 200 with ``{"success": false}`` on failure (including exhausted credits), so this backend
  branches on the ``success`` body field, NEVER on the HTTP status. The key is a URL *path
  segment*, so every error is redacted before it is raised (R7).

:class:`CachingOsintSource` wraps any backend so a re-run hits disk, not the network (caching is
mandatory — the free tiers are tiny), caching the normalized observation so a cached answer —
including a "no data" answer — reconstructs identically.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Literal, Protocol, runtime_checkable
from urllib.parse import quote

from modules.analysis.crypto.cache import ResponseCache, cache_key
from modules.analysis.crypto.errors import DataSourceError
from modules.analysis.crypto.http import JsonHttpClient
from modules.analysis.crypto.ipv4 import pin_ipv4

from .redact import redact_secrets

IndicatorKind = Literal["ip", "domain"]

_SHODAN = "Shodan"
_OTX = "OTX"
_ABUSEIPDB = "AbuseIPDB"
_IPQS = "IPQualityScore"

# The three anonymizer flavours the module aggregates. A source asserts any subset of these.
ANONYMIZER_KINDS: tuple[str, ...] = ("vpn", "proxy", "tor")


# -- normalized observation -------------------------------------------------


@dataclass(frozen=True)
class AnonymizerAssertion:
    """One anonymizer flag a source asserts, with the provenance of HOW it knows.

    ``kind`` is one of ``ANONYMIZER_KINDS``; ``value`` is what the source literally said
    (``True``/``False`` — a source asserting "not tor" is evidence too); ``basis`` names the
    field/API. ``source`` is mandatory, so an assertion without a named source is impossible.
    """

    kind: str
    value: bool
    source: str
    basis: str


@dataclass(frozen=True)
class ReputationSignal:
    """One numeric reputation score a source reports (abuse score, fraud score)."""

    name: str
    value: float
    scale: str
    source: str
    basis: str


@dataclass(frozen=True)
class ExposedService:
    """One service Shodan has already observed exposed on the host (never a live probe)."""

    port: int
    transport: str
    product: str | None = None
    module: str | None = None


@dataclass(frozen=True)
class ThreatAssociation:
    """One threat-intel association (an OTX pulse, or a malware family named by a pulse)."""

    label: str
    kind: str  # "pulse" | "malware_family"
    source: str
    basis: str


@dataclass(frozen=True)
class OtxPulseHit:
    """One OTX pulse returned by a keyword SEARCH (analysis.keyword_collection).

    Distinct from a by-indicator lookup: a *search* asks "which OTX pulses mention this
    keyword?". ``families`` are the malware families the pulse names (mapped to
    ``MalwareFamily`` entities upstream); ``name``/``adversary``/``tags`` are provenance for the
    lead. A pulse match is a lead, never confirmed relevance.
    """

    pulse_id: str
    name: str
    families: tuple[str, ...] = ()
    tags: tuple[str, ...] = ()
    adversary: str | None = None
    reference_count: int = 0


@dataclass(frozen=True)
class OsintObservation:
    """A backend-agnostic answer: whether the source has data, and what it said.

    ``present`` is the single fact the module branches on for the "which sources had data"
    accounting: a source with nothing on the indicator is ``present=False`` — a finding, never
    an exception. ``status`` is the source's raw token kept for provenance. ``limitation`` is a
    source-specific caveat to surface verbatim (e.g. IPQS credits exhausted, AbuseIPDB tier
    limit). Every enrichment field is empty where a source does not report it.
    """

    source: str
    present: bool
    status: str
    anonymizer: tuple[AnonymizerAssertion, ...] = ()
    reputation: tuple[ReputationSignal, ...] = ()
    services: tuple[ExposedService, ...] = ()
    resolved_ips: tuple[str, ...] = ()
    associations: tuple[ThreatAssociation, ...] = ()
    metadata: dict[str, Any] = field(default_factory=dict)
    limitation: str | None = None


@runtime_checkable
class OsintSource(Protocol):
    """The module's view of a passive source: indicator -> a normalized observation."""

    source_name: str
    supports_ip: bool
    supports_domain: bool

    def lookup(self, kind: IndicatorKind, value: str) -> OsintObservation: ...


# -- shared HTTP plumbing ---------------------------------------------------


class _HttpSource:
    """Base for the four backends: URL-key redaction + per-host IPv4 pin around every call.

    Every network call is wrapped so a raised :class:`DataSourceError` / :class:`RateLimitedError`
    has this source's API key stripped (R7 — Shodan and IPQS carry the key in the URL), and so the
    source's host is pinned to IPv4 for the resolution (docs/ENVIRONMENT.md §14).
    """

    source_name: str = ""
    supports_ip: bool = False
    supports_domain: bool = False

    def __init__(self, base_url: str, http: JsonHttpClient, api_key: str | None, host: str) -> None:
        self._base = base_url.rstrip("/")
        self._http = http
        self._api_key = api_key
        self._host = host

    def _redacted(self, exc: DataSourceError) -> DataSourceError:
        """Rebuild *exc* with this source's key removed from its message (R7)."""
        return type(exc)(redact_secrets(str(exc), [self._api_key]))

    def _get_or_status(
        self,
        url: str,
        missing_statuses: frozenset[int],
        headers: dict[str, str] | None = None,
    ) -> tuple[int, Any]:  # noqa: ANN401 (source JSON shape is API-specific)
        try:
            with pin_ipv4(self._host):
                return self._http.get_json_or_status(
                    url, extra_headers=headers, missing_statuses=missing_statuses
                )
        except DataSourceError as exc:
            raise self._redacted(exc) from None

    def _get_json(self, url: str) -> Any:  # noqa: ANN401 (source JSON shape is API-specific)
        try:
            with pin_ipv4(self._host):
                return self._http.get_json(url)
        except DataSourceError as exc:
            raise self._redacted(exc) from None


# -- Shodan -----------------------------------------------------------------


class ShodanSource(_HttpSource):
    """Shodan host + DNS lookups — credit-free reads only, never a scan (R9)."""

    source_name = _SHODAN
    supports_ip = True
    supports_domain = True

    def __init__(self, base_url: str, http: JsonHttpClient, api_key: str | None) -> None:
        super().__init__(base_url, http, api_key, "api.shodan.io")

    def lookup(self, kind: IndicatorKind, value: str) -> OsintObservation:
        """Look *value* up: host info for an IP, DNS resolution for a domain. Lookup-only."""
        if not self._api_key:
            raise DataSourceError("Shodan lookup requires SHODAN_API_KEY (none provided)")
        if kind == "ip":
            return self._lookup_host(value)
        return self._resolve_domain(value)

    def _lookup_host(self, ip: str) -> OsintObservation:
        # /shodan/host/{ip} is credit-FREE. The key is a query param, redacted on any error.
        url = f"{self._base}/shodan/host/{ip}?key={self._api_key}"
        status, payload = self._get_or_status(url, frozenset({404}))
        if status == 404 or not isinstance(payload, dict):
            return OsintObservation(source=self.source_name, present=False, status="no_host_data")
        services = self._services(payload.get("data"))
        ports = payload.get("ports")
        metadata: dict[str, Any] = {
            "org": payload.get("org"),
            "isp": payload.get("isp"),
            "asn": payload.get("asn"),
            "hostnames": payload.get("hostnames"),
            "country": payload.get("country_name"),
            "open_ports": sorted(p for p in ports if isinstance(p, int))
            if isinstance(ports, list)
            else [],
            "tags": payload.get("tags"),
        }
        return OsintObservation(
            source=self.source_name,
            present=True,
            status="host_found",
            services=services,
            metadata=metadata,
        )

    @staticmethod
    def _services(data: Any) -> tuple[ExposedService, ...]:  # noqa: ANN401 (Shodan banner shape)
        if not isinstance(data, list):
            return ()
        services: list[ExposedService] = []
        for entry in data:
            if not isinstance(entry, dict):
                continue
            port = entry.get("port")
            if not isinstance(port, int):
                continue
            transport = entry.get("transport")
            product = entry.get("product")
            shodan_meta = entry.get("_shodan")
            module = shodan_meta.get("module") if isinstance(shodan_meta, dict) else None
            services.append(
                ExposedService(
                    port=port,
                    transport=transport if isinstance(transport, str) else "unknown",
                    product=product if isinstance(product, str) else None,
                    module=module if isinstance(module, str) else None,
                )
            )
        return tuple(services)

    def _resolve_domain(self, domain: str) -> OsintObservation:
        # /dns/resolve is credit-FREE. NOT /dns/domain (costs 1 query credit) — host+resolve only.
        url = f"{self._base}/dns/resolve?hostnames={domain}&key={self._api_key}"
        _status, payload = self._get_or_status(url, frozenset())
        resolved = payload.get(domain) if isinstance(payload, dict) else None
        if not isinstance(resolved, str) or not resolved:
            return OsintObservation(source=self.source_name, present=False, status="no_resolution")
        return OsintObservation(
            source=self.source_name,
            present=True,
            status="resolved",
            resolved_ips=(resolved,),
            metadata={"resolver": "Shodan /dns/resolve"},
        )


# -- OTX --------------------------------------------------------------------


class OtxSource(_HttpSource):
    """AlienVault/LevelBlue OTX general-indicator lookup — authenticated, read-only."""

    source_name = _OTX
    supports_ip = True
    supports_domain = True

    def __init__(self, base_url: str, http: JsonHttpClient, api_key: str | None) -> None:
        super().__init__(base_url, http, api_key, "otx.alienvault.com")

    def lookup(self, kind: IndicatorKind, value: str) -> OsintObservation:
        """Look *value* up in OTX and normalize the pulse/threat-intel answer.

        The ``X-OTX-API-KEY`` header is ALWAYS attached: OTX silently downgrades an
        unauthenticated request to public-only data, so a missing header would quietly return
        the anonymous tier. A 404, or a 200 carrying zero pulses, is "OTX has nothing" — a
        finding, never a failure.
        """
        if not self._api_key:
            raise DataSourceError("OTX lookup requires OTX_API_KEY (none provided)")
        section = "IPv4" if kind == "ip" else "domain"
        url = f"{self._base}/indicators/{section}/{value}/general"
        headers = {"X-OTX-API-KEY": self._api_key}
        status, payload = self._get_or_status(url, frozenset({404}), headers=headers)
        if status == 404 or not isinstance(payload, dict):
            return OsintObservation(source=self.source_name, present=False, status="not_found")
        associations = self._associations(payload)
        pulse_count = self._pulse_count(payload)
        if pulse_count == 0:
            return OsintObservation(
                source=self.source_name,
                present=False,
                status="no_pulses",
                metadata={"pulse_count": 0},
            )
        return OsintObservation(
            source=self.source_name,
            present=True,
            status="pulses_found",
            associations=associations,
            metadata={"pulse_count": pulse_count},
        )

    @staticmethod
    def _pulse_count(payload: dict[str, Any]) -> int:
        info = payload.get("pulse_info")
        if not isinstance(info, dict):
            return 0
        pulses = info.get("pulses")
        return len(pulses) if isinstance(pulses, list) else 0

    def _associations(self, payload: dict[str, Any]) -> tuple[ThreatAssociation, ...]:
        info = payload.get("pulse_info")
        if not isinstance(info, dict) or not isinstance(info.get("pulses"), list):
            return ()
        out: list[ThreatAssociation] = []
        seen_families: set[str] = set()
        for pulse in info["pulses"]:
            if not isinstance(pulse, dict):
                continue
            name = pulse.get("name")
            if isinstance(name, str) and name.strip():
                out.append(
                    ThreatAssociation(
                        label=name.strip(),
                        kind="pulse",
                        source=self.source_name,
                        basis="AlienVault OTX pulse (community threat-intel feed)",
                    )
                )
            for family in self._pulse_families(pulse.get("malware_families")):
                if family.lower() in seen_families:
                    continue
                seen_families.add(family.lower())
                out.append(
                    ThreatAssociation(
                        label=family,
                        kind="malware_family",
                        source=self.source_name,
                        basis="OTX pulse malware_families",
                    )
                )
        return tuple(out)

    @staticmethod
    def _pulse_families(raw: Any) -> list[str]:  # noqa: ANN401 (OTX family shape varies)
        if not isinstance(raw, list):
            return []
        families: list[str] = []
        for item in raw:
            if isinstance(item, str) and item.strip():
                families.append(item.strip())
            elif isinstance(item, dict):
                name = item.get("display_name") or item.get("name")
                if isinstance(name, str) and name.strip():
                    families.append(name.strip())
        return families

    def search_pulses(self, keyword: str, *, limit: int = 50) -> tuple[OtxPulseHit, ...]:
        """Keyword-SEARCH OTX pulses (``GET /search/pulses?q=...``) — authenticated, read-only.

        A thin search seam added for ``analysis.keyword_collection`` — the OTX logic stays here
        where the client, the ``X-OTX-API-KEY`` header, and the IPv4 pin already live. The header
        is ALWAYS attached (an unauthenticated search silently returns the public tier). A 404 or
        an empty result set is "no pulses matched" — an empty tuple (a "no results" finding
        upstream), never a failure. It creates/submits nothing (R9): search is a read.
        """
        if not self._api_key:
            raise DataSourceError("OTX pulse search requires OTX_API_KEY (none provided)")
        url = f"{self._base}/search/pulses?q={quote(keyword)}&limit={limit}"
        headers = {"X-OTX-API-KEY": self._api_key}
        status, payload = self._get_or_status(url, frozenset({404}), headers=headers)
        if status == 404 or not isinstance(payload, dict):
            return ()
        results = payload.get("results")
        if not isinstance(results, list):
            return ()
        hits: list[OtxPulseHit] = []
        for pulse in results:
            if not isinstance(pulse, dict):
                continue
            name = pulse.get("name")
            if not (isinstance(name, str) and name.strip()):
                continue
            raw_tags = pulse.get("tags")
            tags = (
                tuple(t.strip() for t in raw_tags if isinstance(t, str) and t.strip())
                if isinstance(raw_tags, list)
                else ()
            )
            adversary = pulse.get("adversary")
            references = pulse.get("references")
            hits.append(
                OtxPulseHit(
                    pulse_id=str(pulse.get("id") or ""),
                    name=name.strip(),
                    families=tuple(self._pulse_families(pulse.get("malware_families"))),
                    tags=tags,
                    adversary=adversary.strip()
                    if isinstance(adversary, str) and adversary.strip()
                    else None,
                    reference_count=len(references) if isinstance(references, list) else 0,
                )
            )
        return tuple(hits)


# -- AbuseIPDB --------------------------------------------------------------


class AbuseIpdbSource(_HttpSource):
    """AbuseIPDB ``/check`` lookup (IP only) — score/metadata, never reporter PII."""

    source_name = _ABUSEIPDB
    supports_ip = True
    supports_domain = False

    def __init__(
        self,
        base_url: str,
        http: JsonHttpClient,
        api_key: str | None,
        max_age_days: int,
    ) -> None:
        super().__init__(base_url, http, api_key, "api.abuseipdb.com")
        self._max_age_days = max_age_days

    def lookup(self, kind: IndicatorKind, value: str) -> OsintObservation:
        """Look *value* (an IP) up in AbuseIPDB ``/check`` and normalize the answer.

        HTTP 402 means ``maxAgeInDays`` exceeds the plan tier — surfaced as a limitation, not a
        crash. Only the score/metadata are read (``abuseConfidenceScore``, ``totalReports``,
        ``usageType``, ``isp``, ``isTor``); reporter identities are never stored (PII).
        """
        if kind != "ip":
            raise DataSourceError("AbuseIPDB only checks IP addresses")
        if not self._api_key:
            raise DataSourceError("AbuseIPDB lookup requires ABUSEIPDB_API_KEY (none provided)")
        url = f"{self._base}/check?ipAddress={value}&maxAgeInDays={self._max_age_days}"
        headers = {"Key": self._api_key, "Accept": "application/json"}
        status, payload = self._get_or_status(url, frozenset({402}), headers=headers)
        if status == 402:
            return OsintObservation(
                source=self.source_name,
                present=False,
                status="tier_limited",
                limitation=(
                    f"AbuseIPDB maxAgeInDays={self._max_age_days} exceeds this plan's tier "
                    f"(HTTP 402); no reputation was retrieved."
                ),
            )
        data = self._data(payload)
        score = data.get("abuseConfidenceScore")
        is_tor = data.get("isTor")
        total_reports = data.get("totalReports")
        reputation: tuple[ReputationSignal, ...] = ()
        if isinstance(score, int):
            reputation = (
                ReputationSignal(
                    name="abuse_confidence_score",
                    value=float(score),
                    scale="0-100 (higher = more abusive per AbuseIPDB community reports)",
                    source=self.source_name,
                    basis="AbuseIPDB /check abuseConfidenceScore",
                ),
            )
        anonymizer: tuple[AnonymizerAssertion, ...] = ()
        if isinstance(is_tor, bool):
            anonymizer = (
                AnonymizerAssertion(
                    kind="tor", value=is_tor, source=self.source_name, basis="AbuseIPDB isTor"
                ),
            )
        metadata: dict[str, Any] = {
            "total_reports": total_reports if isinstance(total_reports, int) else None,
            "usage_type": data.get("usageType"),
            "isp": data.get("isp"),
            "domain": data.get("domain"),
            "country_code": data.get("countryCode"),
        }
        return OsintObservation(
            source=self.source_name,
            present=True,
            status="checked",
            anonymizer=anonymizer,
            reputation=reputation,
            metadata=metadata,
        )

    def _data(self, payload: Any) -> dict[str, Any]:  # noqa: ANN401 (AbuseIPDB shape is API-specific)
        if not isinstance(payload, dict) or not isinstance(payload.get("data"), dict):
            raise DataSourceError(f"unexpected AbuseIPDB /check shape from {self.source_name}")
        data: dict[str, Any] = payload["data"]
        return data


# -- IPQualityScore ---------------------------------------------------------


class IpQualityScoreSource(_HttpSource):
    """IPQualityScore IP lookup (IP only) — branch on the ``success`` body field, NEVER HTTP.

    IPQS answers HTTP 200 with ``{"success": false}`` on every failure, including exhausted
    credits. Treating the HTTP 200 as success would parse a failure body as data (the same trap
    as MalwareBazaar's ``query_status``), so this backend decides on the ``success`` field: a
    false ``success`` becomes a ``present=False`` observation carrying the IPQS message as a
    limitation — never a crash, never silent.
    """

    source_name = _IPQS
    supports_ip = True
    supports_domain = False

    def __init__(self, base_url: str, http: JsonHttpClient, api_key: str | None) -> None:
        super().__init__(base_url, http, api_key, "www.ipqualityscore.com")

    def lookup(self, kind: IndicatorKind, value: str) -> OsintObservation:
        """Look *value* (an IP) up in IPQS and normalize, branching on the ``success`` field."""
        if kind != "ip":
            raise DataSourceError("IPQualityScore only checks IP addresses")
        if not self._api_key:
            raise DataSourceError(
                "IPQualityScore lookup requires IPQUALITYSCORE_API_KEY (none provided)"
            )
        # The key is a URL PATH SEGMENT — redacted on any raised error (R7). IPQS returns HTTP
        # 200 even on failure, so get_json (which raises only on a non-2xx) is the right client.
        url = f"{self._base}/json/ip/{self._api_key}/{value}"
        payload = self._get_json(url)
        if not isinstance(payload, dict):
            raise DataSourceError("IPQualityScore returned a non-object body")
        if payload.get("success") is not True:
            message = payload.get("message")
            detail = message if isinstance(message, str) and message else "unspecified IPQS error"
            return OsintObservation(
                source=self.source_name,
                present=False,
                status="unavailable",
                limitation=f"IPQS unavailable (success=false): {detail}",
            )
        anonymizer = self._anonymizer(payload)
        reputation = self._reputation(payload)
        metadata: dict[str, Any] = {
            "recent_abuse": payload.get("recent_abuse"),
            "is_crawler": payload.get("is_crawler"),
            "isp": payload.get("ISP"),
            "country_code": payload.get("country_code"),
            "connection_type": payload.get("connection_type"),
        }
        return OsintObservation(
            source=self.source_name,
            present=True,
            status="success",
            anonymizer=anonymizer,
            reputation=reputation,
            metadata=metadata,
        )

    def _anonymizer(self, payload: dict[str, Any]) -> tuple[AnonymizerAssertion, ...]:
        out: list[AnonymizerAssertion] = []
        for kind in ANONYMIZER_KINDS:
            value = payload.get(kind)
            if isinstance(value, bool):
                out.append(
                    AnonymizerAssertion(
                        kind=kind, value=value, source=self.source_name, basis=f"IPQS {kind}"
                    )
                )
        return tuple(out)

    def _reputation(self, payload: dict[str, Any]) -> tuple[ReputationSignal, ...]:
        fraud = payload.get("fraud_score")
        if not isinstance(fraud, (int, float)) or isinstance(fraud, bool):
            return ()
        return (
            ReputationSignal(
                name="fraud_score",
                value=float(fraud),
                scale="0-100 (higher = riskier per IPQS)",
                source=self.source_name,
                basis="IPQS fraud_score",
            ),
        )


# -- caching ----------------------------------------------------------------


def _anonymizer_to_dict(a: AnonymizerAssertion) -> dict[str, Any]:
    return {"kind": a.kind, "value": a.value, "source": a.source, "basis": a.basis}


def _reputation_to_dict(r: ReputationSignal) -> dict[str, Any]:
    return {
        "name": r.name,
        "value": r.value,
        "scale": r.scale,
        "source": r.source,
        "basis": r.basis,
    }


def _service_to_dict(s: ExposedService) -> dict[str, Any]:
    return {"port": s.port, "transport": s.transport, "product": s.product, "module": s.module}


def _association_to_dict(t: ThreatAssociation) -> dict[str, Any]:
    return {"label": t.label, "kind": t.kind, "source": t.source, "basis": t.basis}


def observation_to_dict(obs: OsintObservation) -> dict[str, Any]:
    """Serialize an :class:`OsintObservation` to a JSON-safe dict for the cache."""
    return {
        "source": obs.source,
        "present": obs.present,
        "status": obs.status,
        "anonymizer": [_anonymizer_to_dict(a) for a in obs.anonymizer],
        "reputation": [_reputation_to_dict(r) for r in obs.reputation],
        "services": [_service_to_dict(s) for s in obs.services],
        "resolved_ips": list(obs.resolved_ips),
        "associations": [_association_to_dict(t) for t in obs.associations],
        "metadata": obs.metadata,
        "limitation": obs.limitation,
    }


def observation_from_dict(data: dict[str, Any]) -> OsintObservation:
    """Reconstruct an :class:`OsintObservation` from :func:`observation_to_dict` output."""
    return OsintObservation(
        source=data["source"],
        present=data["present"],
        status=data["status"],
        anonymizer=tuple(
            AnonymizerAssertion(
                kind=a["kind"], value=a["value"], source=a["source"], basis=a["basis"]
            )
            for a in data.get("anonymizer", [])
        ),
        reputation=tuple(
            ReputationSignal(
                name=r["name"],
                value=r["value"],
                scale=r["scale"],
                source=r["source"],
                basis=r["basis"],
            )
            for r in data.get("reputation", [])
        ),
        services=tuple(
            ExposedService(
                port=s["port"], transport=s["transport"], product=s["product"], module=s["module"]
            )
            for s in data.get("services", [])
        ),
        resolved_ips=tuple(data.get("resolved_ips", [])),
        associations=tuple(
            ThreatAssociation(
                label=t["label"], kind=t["kind"], source=t["source"], basis=t["basis"]
            )
            for t in data.get("associations", [])
        ),
        metadata=data.get("metadata") or {},
        limitation=data.get("limitation"),
    )


class CachingOsintSource:
    """Wrap a backend with on-disk caching so a re-run makes zero network calls.

    A cache hit reconstructs the observation from disk and never calls the wrapped backend (so
    the rate limiter inside the backend's HTTP client is never touched on a hit). Only a real
    miss delegates to ``inner``. A "no data" answer is cached too, so an indicator a source has
    nothing on is not re-queried on every re-run.
    """

    def __init__(self, inner: OsintSource, cache: ResponseCache) -> None:
        self._inner = inner
        self._cache = cache
        self.source_name = inner.source_name
        self.supports_ip = inner.supports_ip
        self.supports_domain = inner.supports_domain

    def lookup(self, kind: IndicatorKind, value: str) -> OsintObservation:
        key = cache_key(self._inner.source_name, kind, value)
        cached = self._cache.get(key)
        if cached is not None:
            return observation_from_dict(cached)
        observation = self._inner.lookup(kind, value)
        self._cache.put(key, observation_to_dict(observation))
        return observation
