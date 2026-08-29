"""CVE source backends — the authoritative NVD backbone plus threat-intel context.

Each backend normalizes into a :class:`~modules.lookup.cve.report.CveReport`, mirroring the
reputation/OSINT seams exactly: one shape, swappable clients, honest not_found / not_configured
states, and NO fabrication. Every network call reuses the engine's existing read-only plumbing —
:class:`~modules.analysis.crypto.http.JsonHttpClient`, the per-host IPv4 pin, and R7 key redaction.

* :class:`NvdSource` — NVD 2.0 ``?cveId=`` lookup. FREE and KEYLESS; an optional ``apiKey`` header
  (env-sourced, never hardcoded — R7) only raises the rate limit. A 404 or an empty
  ``vulnerabilities`` list is "unknown/reserved CVE" — a ``not_found`` finding, never invented data.
* :class:`OtxCveSource` / :class:`VirusTotalCveSource` — CVE CONTEXT from the OTX and VirusTotal
  endpoints (reusing their base URLs + keys): in-the-wild discussion (OTX pulses / related actors /
  malware) and VT's collection context. A 404 / empty result is a clean ``not_found``.
* :class:`MispCveSource` / :class:`OpenCtiCveSource` — DORMANT by default. When their URL/credential
  is unset they return ``not_configured`` WITHOUT any network call (the CTI module's graceful-
  degrade philosophy: an absent MISP/OpenCTI is never fatal). Configure the URL + key/token and they
  participate with zero code change, querying the CVE's vulnerability object.

Every result carries the same external-claim discipline once the dispatcher wraps it: NVD is
authoritative but still an external-source CLAIM, never a confirmed QAIF fact.
"""

from __future__ import annotations

from typing import Any
from urllib.parse import urlsplit

from modules.analysis.crypto.cache import ResponseCache, cache_key
from modules.analysis.crypto.errors import DataSourceError
from modules.analysis.crypto.http import JsonHttpClient
from modules.analysis.crypto.ipv4 import pin_ipv4
from modules.analysis.osint.redact import redact_secrets

from .report import CveReport, CveSource, cve_report_from_dict, cve_report_to_dict

# Bound every list we surface (CPEs, references, pulses): a real CVE can match hundreds of products,
# and the point is a legible answer, not a dump. The total is reported alongside so truncation is
# disclosed, never silent.
_MAX_LIST = 25

_SOURCE_NVD = "NVD"
_SOURCE_OTX = "OTX"
_SOURCE_VIRUSTOTAL = "VirusTotal"
_SOURCE_MISP = "MISP"
_SOURCE_OPENCTI = "OpenCTI"

_FAMILY_VULNERABILITY = "vulnerability"
_FAMILY_OSINT = "osint"
_FAMILY_REPUTATION = "reputation"
_FAMILY_CTI = "cti"


def _redacted(exc: DataSourceError, key: str | None) -> DataSourceError:
    """Rebuild *exc* with *key* stripped from its message (R7) — defence in depth."""
    return type(exc)(redact_secrets(str(exc), [key]))


def _bounded(values: list[str]) -> tuple[list[str], int]:
    """Return (first ``_MAX_LIST`` unique values, total unique count) — truncation disclosed."""
    seen: list[str] = []
    total = 0
    known: set[str] = set()
    for v in values:
        if v in known:
            continue
        known.add(v)
        total += 1
        if len(seen) < _MAX_LIST:
            seen.append(v)
    return seen, total


# -- NVD (the authoritative backbone) ---------------------------------------


class NvdSource:
    """NVD 2.0 single-CVE lookup — keyless, read-only; a 404/empty result is ``not_found``."""

    source_name = _SOURCE_NVD
    family = _FAMILY_VULNERABILITY

    _MISSING = frozenset({404})

    def __init__(self, base_url: str, http: JsonHttpClient, api_key: str | None = None) -> None:
        self._base = base_url.rstrip("/")
        self._http = http
        self._api_key = api_key

    def lookup(self, cve_id: str) -> CveReport:
        """Look *cve_id* up in NVD 2.0 and normalize the record.

        The optional ``apiKey`` header only raises the rate limit (keyless works). A 404, or a 200
        whose ``vulnerabilities`` array is empty (an unknown/reserved id), is a ``present=False``
        ``not_found`` report — never fabricated CVSS/exploitation data. An unexpected 200 shape is
        surfaced loudly as an error rather than parsed as an empty hit.
        """
        url = f"{self._base}?cveId={cve_id}"
        headers = {"apiKey": self._api_key} if self._api_key else None
        try:
            status, payload = self._http.get_json_or_status(
                url, extra_headers=headers, missing_statuses=self._MISSING
            )
        except DataSourceError as exc:
            raise _redacted(exc, self._api_key) from None
        if status == 404:
            return CveReport(source=self.source_name, present=False, status="not_found")
        if not isinstance(payload, dict):
            raise DataSourceError(f"NVD returned a non-object body for {cve_id}")
        vulnerabilities = payload.get("vulnerabilities")
        if not isinstance(vulnerabilities, list) or not vulnerabilities:
            # totalResults == 0 — the id is unknown/reserved. A finding, not a failure.
            return CveReport(source=self.source_name, present=False, status="not_found")
        first = vulnerabilities[0]
        cve = first.get("cve") if isinstance(first, dict) else None
        if not isinstance(cve, dict):
            raise DataSourceError(f"unexpected NVD /cves/2.0 shape for {cve_id}")
        return CveReport(
            source=self.source_name, present=True, status="found", metadata=self._parse(cve)
        )

    def _parse(self, cve: dict[str, Any]) -> dict[str, Any]:
        cpe, cpe_total = self._cpe(cve.get("configurations"))
        refs, refs_total = self._references(cve.get("references"))
        return {
            "cve_id": cve.get("id"),
            # R8: NVD timestamps are kept EXACTLY as given (ISO-8601, UTC), never reformatted.
            "published": cve.get("published"),
            "last_modified": cve.get("lastModified"),
            "vuln_status": cve.get("vulnStatus"),
            "description": self._english_description(cve.get("descriptions")),
            "cvss": self._cvss(cve.get("metrics")),
            "affected_products": cpe,
            "affected_products_total": cpe_total,
            "references": refs,
            "references_total": refs_total,
            "cisa_kev": self._kev(cve),
        }

    @staticmethod
    def _english_description(descriptions: Any) -> str | None:  # noqa: ANN401
        if not isinstance(descriptions, list):
            return None
        for item in descriptions:
            if isinstance(item, dict) and item.get("lang") == "en":
                value = item.get("value")
                if isinstance(value, str) and value.strip():
                    return value.strip()
        return None

    @staticmethod
    def _cvss(metrics: Any) -> dict[str, Any] | None:  # noqa: ANN401 (NVD metrics shape varies)
        """Extract the base CVSS, preferring v3.1 -> v3.0 -> v2 (severity differs per version)."""
        if not isinstance(metrics, dict):
            return None
        for key, version in (
            ("cvssMetricV31", "3.1"),
            ("cvssMetricV30", "3.0"),
            ("cvssMetricV2", "2.0"),
        ):
            entries = metrics.get(key)
            if not isinstance(entries, list) or not entries or not isinstance(entries[0], dict):
                continue
            entry = entries[0]
            data = entry.get("cvssData")
            data = data if isinstance(data, dict) else {}
            base = data.get("baseScore")
            # v3 carries baseSeverity inside cvssData; v2 carries it on the metric entry.
            severity = data.get("baseSeverity") or entry.get("baseSeverity")
            return {
                "version": version,
                "base_score": base if isinstance(base, (int, float)) else None,
                "severity": severity if isinstance(severity, str) else None,
                "vector": data.get("vectorString"),
                "source": entry.get("source"),
                "type": entry.get("type"),
            }
        return None

    @staticmethod
    def _cpe(configurations: Any) -> tuple[list[str], int]:  # noqa: ANN401 (NVD config shape)
        if not isinstance(configurations, list):
            return [], 0
        criteria: list[str] = []
        for config in configurations:
            nodes = config.get("nodes") if isinstance(config, dict) else None
            if not isinstance(nodes, list):
                continue
            for node in nodes:
                matches = node.get("cpeMatch") if isinstance(node, dict) else None
                if not isinstance(matches, list):
                    continue
                for match in matches:
                    if not isinstance(match, dict):
                        continue
                    value = match.get("criteria")
                    if isinstance(value, str) and value.strip():
                        criteria.append(value.strip())
        return _bounded(criteria)

    @staticmethod
    def _references(references: Any) -> tuple[list[str], int]:  # noqa: ANN401
        if not isinstance(references, list):
            return [], 0
        urls: list[str] = []
        for ref in references:
            if isinstance(ref, dict):
                url = ref.get("url")
                if isinstance(url, str) and url.strip():
                    urls.append(url.strip())
        return _bounded(urls)

    @staticmethod
    def _kev(cve: dict[str, Any]) -> dict[str, Any]:
        """CISA Known-Exploited-Vulnerabilities flag, if NVD carries it (cisaExploitAdd/…)."""
        exploit_add = cve.get("cisaExploitAdd")
        if not (isinstance(exploit_add, str) and exploit_add.strip()):
            return {"known_exploited": False}
        return {
            "known_exploited": True,
            "cisa_exploit_add": exploit_add,
            "cisa_action_due": cve.get("cisaActionDue"),
            "cisa_vulnerability_name": cve.get("cisaVulnerabilityName"),
            "cisa_required_action": cve.get("cisaRequiredAction"),
        }


# -- OTX CVE context --------------------------------------------------------


class OtxCveSource:
    """AlienVault/LevelBlue OTX CVE lookup — pulses / related actors / malware (read-only)."""

    source_name = _SOURCE_OTX
    family = _FAMILY_OSINT

    _MISSING = frozenset({404})

    def __init__(self, base_url: str, http: JsonHttpClient, api_key: str | None) -> None:
        self._base = base_url.rstrip("/")
        self._http = http
        self._api_key = api_key

    def lookup(self, cve_id: str) -> CveReport:
        """Look *cve_id* up in OTX ``/indicators/cve/{CVE}/general``. No pulses is ``not_found``."""
        if not self._api_key:
            raise DataSourceError("OTX CVE lookup requires OTX_API_KEY (none provided)")
        url = f"{self._base}/indicators/cve/{cve_id}/general"
        headers = {"X-OTX-API-KEY": self._api_key}
        try:
            with pin_ipv4("otx.alienvault.com"):
                status, payload = self._http.get_json_or_status(
                    url, extra_headers=headers, missing_statuses=self._MISSING
                )
        except DataSourceError as exc:
            raise _redacted(exc, self._api_key) from None
        if status == 404 or not isinstance(payload, dict):
            return CveReport(source=self.source_name, present=False, status="not_found")
        pulses, families, adversaries, pulse_count = self._pulse_context(payload)
        references, ref_total = _bounded(self._references(payload))
        present = pulse_count > 0
        metadata: dict[str, Any] = {
            "pulse_count": pulse_count,
            "pulses": pulses,
            "malware_families": families,
            "adversaries": adversaries,
            "references": references,
            "references_total": ref_total,
        }
        return CveReport(
            source=self.source_name,
            present=present,
            status="pulses_found" if present else "no_pulses",
            metadata=metadata,
        )

    @staticmethod
    def _pulse_context(
        payload: dict[str, Any],
    ) -> tuple[list[str], list[str], list[str], int]:
        info = payload.get("pulse_info")
        pulses = info.get("pulses") if isinstance(info, dict) else None
        if not isinstance(pulses, list):
            return [], [], [], 0
        names: list[str] = []
        families: list[str] = []
        adversaries: list[str] = []
        for pulse in pulses:
            if not isinstance(pulse, dict):
                continue
            name = pulse.get("name")
            if isinstance(name, str) and name.strip():
                names.append(name.strip())
            adversary = pulse.get("adversary")
            if isinstance(adversary, str) and adversary.strip():
                adversaries.append(adversary.strip())
            raw_families = pulse.get("malware_families")
            if isinstance(raw_families, list):
                for fam in raw_families:
                    if isinstance(fam, str) and fam.strip():
                        families.append(fam.strip())
                    elif isinstance(fam, dict):
                        label = fam.get("display_name") or fam.get("name")
                        if isinstance(label, str) and label.strip():
                            families.append(label.strip())
        bounded_names, _ = _bounded(names)
        bounded_families, _ = _bounded(families)
        bounded_adversaries, _ = _bounded(adversaries)
        return bounded_names, bounded_families, bounded_adversaries, len(pulses)

    @staticmethod
    def _references(payload: dict[str, Any]) -> list[str]:
        refs = payload.get("references")
        if not isinstance(refs, list):
            return []
        return [r.strip() for r in refs if isinstance(r, str) and r.strip()]


# -- VirusTotal CVE context -------------------------------------------------


class VirusTotalCveSource:
    """VirusTotal CVE collection context — read-only; a 404 is "unknown to VT" (``not_found``)."""

    source_name = _SOURCE_VIRUSTOTAL
    family = _FAMILY_REPUTATION

    _MISSING = frozenset({404})

    def __init__(self, base_url: str, http: JsonHttpClient, api_key: str | None) -> None:
        self._base = base_url.rstrip("/")
        self._http = http
        self._api_key = api_key

    def lookup(self, cve_id: str) -> CveReport:
        """Look *cve_id* up as a VT collection (``/collections/{id}``). A 404 is ``not_found``."""
        if not self._api_key:
            raise DataSourceError(
                "VirusTotal CVE lookup requires VIRUSTOTAL_API_KEY (none provided)"
            )
        url = f"{self._base}/collections/{cve_id}"
        try:
            with pin_ipv4(urlsplit(self._base).hostname):
                status, payload = self._http.get_json_or_status(
                    url, extra_headers={"x-apikey": self._api_key}, missing_statuses=self._MISSING
                )
        except DataSourceError as exc:
            raise _redacted(exc, self._api_key) from None
        if status == 404:
            return CveReport(source=self.source_name, present=False, status="not_found")
        attributes = self._attributes(payload, cve_id)
        return CveReport(
            source=self.source_name,
            present=True,
            status="found",
            metadata=self._parse(attributes),
        )

    @staticmethod
    def _attributes(payload: Any, cve_id: str) -> dict[str, Any]:  # noqa: ANN401
        if not isinstance(payload, dict):
            raise DataSourceError(f"VirusTotal returned a non-object body for {cve_id}")
        data = payload.get("data")
        if not isinstance(data, dict) or not isinstance(data.get("attributes"), dict):
            raise DataSourceError(f"unexpected VirusTotal /collections shape for {cve_id}")
        attributes: dict[str, Any] = data["attributes"]
        return attributes

    @staticmethod
    def _parse(attributes: dict[str, Any]) -> dict[str, Any]:
        # Surface the human description plus any *_count relationship counts VT reports (files,
        # references, threat actors …) — read defensively, never invented.
        counts = {
            k: v for k, v in attributes.items() if k.endswith("_count") and isinstance(v, int)
        }
        return {
            "name": attributes.get("name"),
            "description": attributes.get("description"),
            # R8: VT timestamps kept as given (epoch seconds, as VT emits them).
            "creation_date": attributes.get("creation_date"),
            "last_modification_date": attributes.get("last_modification_date"),
            "related_counts": counts,
        }


# -- MISP (dormant by default) ----------------------------------------------


class MispCveSource:
    """MISP CVE (vulnerability) lookup — DORMANT until MISP_URL + MISP_KEY are set.

    Unconfigured, it returns ``not_configured`` WITHOUT any network call — an absent MISP is never
    fatal (the CTI module's philosophy). Configured, it searches MISP attributes for the CVE via the
    read-only ``/attributes/restSearch`` endpoint (the ``Authorization`` header carries the key).
    """

    source_name = _SOURCE_MISP
    family = _FAMILY_CTI

    def __init__(self, url: str | None, key: str | None, http: JsonHttpClient) -> None:
        self._url = url
        self._key = key
        self._http = http

    @property
    def configured(self) -> bool:
        return bool(self._url and self._key)

    def lookup(self, cve_id: str) -> CveReport:
        if not self.configured:
            return CveReport.not_configured(
                self.source_name,
                "MISP_URL/MISP_KEY are unset — the MISP source is dormant (configure to enable).",
            )
        assert self._url is not None and self._key is not None  # narrowed by `configured`
        endpoint = f"{self._url.rstrip('/')}/attributes/restSearch"
        headers = {
            "Authorization": self._key,
            "Accept": "application/json",
            "Content-Type": "application/json",
        }
        body = {"returnFormat": "json", "type": "vulnerability", "value": cve_id}
        try:
            payload = self._http.post_json(endpoint, body, extra_headers=headers)
        except DataSourceError as exc:
            raise _redacted(exc, self._key) from None
        attributes = self._attributes(payload)
        event_ids, _ = _bounded([str(a.get("event_id")) for a in attributes if a.get("event_id")])
        present = bool(attributes)
        return CveReport(
            source=self.source_name,
            present=present,
            status="found" if present else "not_found",
            metadata={"attribute_count": len(attributes), "event_ids": event_ids},
        )

    @staticmethod
    def _attributes(payload: Any) -> list[dict[str, Any]]:  # noqa: ANN401 (MISP shape is API-specific)
        response = payload.get("response") if isinstance(payload, dict) else None
        raw = response.get("Attribute") if isinstance(response, dict) else None
        if not isinstance(raw, list):
            return []
        return [a for a in raw if isinstance(a, dict)]


# -- OpenCTI (dormant by default) -------------------------------------------

_OPENCTI_QUERY = (
    "query Vuln($name: String!) { vulnerabilities(search: $name, first: 5) { edges { node { "
    "name description x_opencti_base_score x_opencti_base_severity } } } }"
)


class OpenCtiCveSource:
    """OpenCTI CVE (Vulnerability) lookup — DORMANT until OPENCTI_URL + OPENCTI_TOKEN are set.

    Unconfigured, it returns ``not_configured`` WITHOUT any network call. Configured, it queries the
    OpenCTI GraphQL API for the Vulnerability object named by the CVE (the ``Authorization: Bearer``
    header carries the token, R7). Read-only: a query, never a mutation.
    """

    source_name = _SOURCE_OPENCTI
    family = _FAMILY_CTI

    def __init__(self, url: str | None, token: str | None, http: JsonHttpClient) -> None:
        self._url = url
        self._token = token
        self._http = http

    @property
    def configured(self) -> bool:
        return bool(self._url and self._token)

    def lookup(self, cve_id: str) -> CveReport:
        if not self.configured:
            return CveReport.not_configured(
                self.source_name,
                "OPENCTI_URL/OPENCTI_TOKEN are unset — the OpenCTI source is dormant "
                "(configure to enable).",
            )
        assert self._url is not None and self._token is not None  # narrowed by `configured`
        endpoint = f"{self._url.rstrip('/')}/graphql"
        headers = {
            "Authorization": f"Bearer {self._token}",
            "Content-Type": "application/json",
        }
        body = {"query": _OPENCTI_QUERY, "variables": {"name": cve_id}}
        try:
            payload = self._http.post_json(endpoint, body, extra_headers=headers)
        except DataSourceError as exc:
            raise _redacted(exc, self._token) from None
        node = self._first_node(payload, cve_id)
        if node is None:
            return CveReport(source=self.source_name, present=False, status="not_found")
        return CveReport(
            source=self.source_name,
            present=True,
            status="found",
            metadata={
                "name": node.get("name"),
                "description": node.get("description"),
                "base_score": node.get("x_opencti_base_score"),
                "base_severity": node.get("x_opencti_base_severity"),
            },
        )

    @staticmethod
    def _first_node(payload: Any, cve_id: str) -> dict[str, Any] | None:  # noqa: ANN401
        data = payload.get("data") if isinstance(payload, dict) else None
        vulns = data.get("vulnerabilities") if isinstance(data, dict) else None
        edges = vulns.get("edges") if isinstance(vulns, dict) else None
        if not isinstance(edges, list):
            return None
        wanted = cve_id.upper()
        for edge in edges:
            node = edge.get("node") if isinstance(edge, dict) else None
            if isinstance(node, dict) and str(node.get("name", "")).upper() == wanted:
                return node
        # No exact-name match — OpenCTI had nothing for this CVE.
        return None


# -- caching ----------------------------------------------------------------


class CachingCveSource:
    """Wrap a backend with on-disk caching so a re-run makes zero network calls.

    A cache hit reconstructs the report from disk and never calls the wrapped backend. A dormant
    (``not_configured``) answer is NOT cached, so a source lights up the instant its URL/key is set
    (no stale "dormant" answer lingers) — the graceful-degrade promise stays honest.
    """

    def __init__(self, inner: CveSource, cache: ResponseCache) -> None:
        self._inner = inner
        self._cache = cache
        self.source_name = inner.source_name
        self.family = inner.family

    def lookup(self, cve_id: str) -> CveReport:
        key = cache_key(self._inner.source_name, "cve", cve_id)
        cached = self._cache.get(key)
        if cached is not None:
            return cve_report_from_dict(cached)
        report = self._inner.lookup(cve_id)
        if report.configured:  # never cache a dormant source's not_configured state
            self._cache.put(key, cve_report_to_dict(report))
        return report
