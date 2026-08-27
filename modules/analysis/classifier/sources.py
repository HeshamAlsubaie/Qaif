"""The reputation-source seam: one normalized report shape, swappable backends.

The module is written against :class:`ReputationSource` — *file hash -> what this
source says about it* — and knows nothing about which API produced the answer. Each
backend normalizes into :class:`SourceReport`: whether the hash is *present* in that
source, the family label(s) it assigns (each carrying WHICH source and on what basis —
a family label with no source is impossible to construct here), the detection counts it
reports, and provenance metadata.

Two backends:

* :class:`MalwareBazaarSource` — abuse.ch MalwareBazaar ``get_info``. CRITICAL: this API
  returns HTTP 200 *even on failure*; the real result is the ``query_status`` body field,
  so this backend branches on ``query_status`` and NEVER on the HTTP status code. A
  ``hash_not_found`` is a "not present" report (a finding upstream), not an error; any
  other non-``ok`` status (``no_api_key``, ``illegal_hash``, ``user_blacklisted`` …) is
  surfaced as a :class:`DataSourceError` rather than parsed as a hit. Lookup-only: the
  sample binary is never downloaded (no ``get_file``).
* :class:`VirusTotalSource` — VirusTotal ``GET /files/<hash>``. A 404 means the hash is
  unknown to VT — a "not present" report, not an error (see
  :meth:`~modules.analysis.crypto.http.JsonHttpClient.get_json_or_status`).

:class:`CachingReputationSource` wraps any backend so a re-run hits disk, not the network
(caching is mandatory, and VT's free budget is tiny). It reuses the crypto module's
:class:`~modules.analysis.crypto.cache.ResponseCache`/``cache_key``, caching the normalized
report so a cached answer — including a "not present" answer — reconstructs identically.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Protocol, runtime_checkable
from urllib.parse import urlsplit

from modules.analysis.crypto.cache import ResponseCache, cache_key
from modules.analysis.crypto.errors import DataSourceError
from modules.analysis.crypto.http import JsonHttpClient

from .ipv4 import pin_ipv4

# MalwareBazaar query_status tokens that mean "this hash is not in the corpus" (a finding,
# not a failure). Everything else that is not "ok" is an error surfaced to the investigator.
_MB_NOT_FOUND_STATUSES = frozenset({"hash_not_found", "no_result", "no_results"})
# The equivalent "nothing matched" tokens for a keyword/signature SEARCH (get_siginfo): a
# no-match is a "no results" finding upstream (analysis.keyword_collection), never a failure.
_MB_SEARCH_NOT_FOUND_STATUSES = frozenset(
    {"no_results", "no_result", "signature_not_found", "tag_not_found", "hash_not_found"}
)

_SOURCE_MALWAREBAZAAR = "MalwareBazaar"
_SOURCE_VIRUSTOTAL = "VirusTotal"


@dataclass(frozen=True)
class SourceFamily:
    """One malware-family label a source assigned, with the provenance of HOW it did so.

    ``name`` is the label the source *literally* reported (e.g. ``"Emotet"`` or
    ``"emotet"``); it is never rewritten to a canonical alias — cross-vendor family naming
    is not standardized, and canonicalization is a correlation-layer concern. ``source`` and
    ``basis`` are mandatory, so a family label without a named source cannot be constructed.
    """

    name: str
    source: str
    basis: str


@dataclass(frozen=True)
class SourceReport:
    """A backend-agnostic answer: whether the hash is present, and what the source said.

    ``present`` is the single fact the module branches on: a hash unknown to the source is
    ``present=False`` with empty ``families`` — a finding, never an exception. ``status`` is
    the source's raw status token (MalwareBazaar ``query_status``; VirusTotal
    ``"found"``/``"not_found"``) kept for provenance. ``detections`` and ``metadata`` are
    source-specific provenance (VT detection counts; MB file_type/first_seen/tags), empty
    where a source does not report them.
    """

    source: str
    present: bool
    status: str
    families: tuple[SourceFamily, ...] = ()
    detections: dict[str, int] | None = None
    metadata: dict[str, Any] | None = None


@dataclass(frozen=True)
class MalwareBazaarSearchResult:
    """A normalized MalwareBazaar keyword/signature-SEARCH answer (analysis.keyword_collection).

    Distinct from :class:`SourceReport` (a by-hash lookup): a *search* asks "what samples does
    MalwareBazaar hold for this malware-family signature?" ``present`` is whether any sample
    matched; ``family`` is the signature label MalwareBazaar returned (the canonical family
    name); ``sample_count`` and ``sample_hashes`` are the matching samples — leads, never
    downloaded. A no-match is ``present=False`` (a finding upstream), never an exception.
    """

    query: str
    present: bool
    status: str
    family: str | None = None
    sample_count: int = 0
    sample_hashes: tuple[str, ...] = ()


@runtime_checkable
class ReputationSource(Protocol):
    """The module's view of a reputation API: hash -> a normalized :class:`SourceReport`."""

    source_name: str

    def lookup(self, file_hash: str) -> SourceReport: ...


# -- MalwareBazaar ----------------------------------------------------------


class MalwareBazaarSource:
    """abuse.ch MalwareBazaar ``get_info`` lookup — branch on ``query_status``, never HTTP.

    Lookup-only: it reports what MalwareBazaar already knows about a hash and never
    downloads the sample (no ``get_file``). The ``Auth-Key`` header carries the API key
    (env-sourced, never hardcoded — R7); MalwareBazaar requires it, so a missing key
    yields a ``no_api_key`` body which this backend surfaces as a clear error, not a hit.
    """

    source_name = _SOURCE_MALWAREBAZAAR

    def __init__(self, base_url: str, http: JsonHttpClient, api_key: str | None) -> None:
        self._url = base_url
        self._http = http
        self._api_key = api_key

    def lookup(self, file_hash: str) -> SourceReport:
        """Look *file_hash* up in MalwareBazaar and normalize the ``get_info`` answer.

        Branches ONLY on the ``query_status`` body field (the API returns HTTP 200 even on
        failure): ``ok`` -> a present report parsed from the sample record; a not-found
        status -> a ``present=False`` report; anything else -> a :class:`DataSourceError`.
        """
        headers = {"Auth-Key": self._api_key} if self._api_key else None
        # Pin IPv4 for this host: MalwareBazaar's IPv6 endpoint hangs on some networks (§14).
        with pin_ipv4(urlsplit(self._url).hostname):
            payload = self._http.post_form(
                self._url, {"query": "get_info", "hash": file_hash}, extra_headers=headers
            )
        if not isinstance(payload, dict):
            raise DataSourceError(f"MalwareBazaar returned a non-object body for {file_hash}")
        status = payload.get("query_status")
        if status == "ok":
            return self._parse_ok(payload, file_hash)
        if status in _MB_NOT_FOUND_STATUSES:
            return SourceReport(
                source=self.source_name, present=False, status=str(status), families=()
            )
        # no_api_key / illegal_hash / user_blacklisted / http_post_expected / etc.: never
        # parse a body that is not 'ok' as if it were a hit — surface it loudly (R-loud).
        raise DataSourceError(
            f"MalwareBazaar get_info returned query_status={status!r} for {file_hash}"
        )

    def _parse_ok(self, payload: dict[str, Any], file_hash: str) -> SourceReport:
        data = payload.get("data")
        if not isinstance(data, list) or not data or not isinstance(data[0], dict):
            raise DataSourceError(
                f"MalwareBazaar query_status=ok but no sample record for {file_hash}"
            )
        record = data[0]
        families: list[SourceFamily] = []
        signature = record.get("signature")
        if isinstance(signature, str) and signature.strip():
            families.append(
                SourceFamily(
                    name=signature.strip(),
                    source=self.source_name,
                    basis="MalwareBazaar signature (abuse.ch)",
                )
            )
        vendor_intel = record.get("vendor_intel")
        metadata: dict[str, Any] = {
            "file_type": record.get("file_type"),
            "first_seen": record.get("first_seen"),
            "tags": record.get("tags"),
            "vendor_intel_sources": sorted(vendor_intel) if isinstance(vendor_intel, dict) else [],
        }
        return SourceReport(
            source=self.source_name,
            present=True,
            status="ok",
            families=tuple(families),
            metadata=metadata,
        )

    def search(self, term: str, *, limit: int = 50) -> MalwareBazaarSearchResult:
        """Keyword-SEARCH MalwareBazaar by signature (malware family). Lookup-only, no download.

        A thin search seam added for ``analysis.keyword_collection`` — the source logic stays
        here where the MalwareBazaar client, ``Auth-Key`` header, and IPv4 pin already live.
        Uses ``get_siginfo`` (the family/signature search); branches ONLY on the ``query_status``
        body field (the API returns HTTP 200 even on failure): ``ok`` -> the matching samples;
        a not-found status -> an empty ``present=False`` result (a "no results" finding upstream);
        anything else -> a :class:`DataSourceError`. Sample binaries are never fetched (no
        ``get_file``): only their hashes are read, as leads.
        """
        headers = {"Auth-Key": self._api_key} if self._api_key else None
        # Pin IPv4 for this host: MalwareBazaar's IPv6 endpoint hangs on some networks (§14).
        with pin_ipv4(urlsplit(self._url).hostname):
            payload = self._http.post_form(
                self._url,
                {"query": "get_siginfo", "signature": term, "limit": str(limit)},
                extra_headers=headers,
            )
        if not isinstance(payload, dict):
            raise DataSourceError(
                f"MalwareBazaar returned a non-object body for signature {term!r}"
            )
        status = payload.get("query_status")
        if status == "ok":
            return self._parse_search(term, payload)
        if status in _MB_SEARCH_NOT_FOUND_STATUSES:
            return MalwareBazaarSearchResult(query=term, present=False, status=str(status))
        # Any other non-'ok' status is surfaced loudly, never parsed as an empty hit (R-loud).
        raise DataSourceError(
            f"MalwareBazaar get_siginfo returned query_status={status!r} for signature {term!r}"
        )

    def _parse_search(self, term: str, payload: dict[str, Any]) -> MalwareBazaarSearchResult:
        data = payload.get("data")
        if not isinstance(data, list) or not data:
            return MalwareBazaarSearchResult(query=term, present=False, status="ok")
        hashes: list[str] = []
        family: str | None = None
        for record in data:
            if not isinstance(record, dict):
                continue
            digest = record.get("sha256_hash")
            if isinstance(digest, str) and digest.strip():
                hashes.append(digest.strip())
            signature = record.get("signature")
            if family is None and isinstance(signature, str) and signature.strip():
                family = signature.strip()
        return MalwareBazaarSearchResult(
            query=term,
            present=bool(hashes),
            status="ok",
            family=family or term,
            sample_count=len(hashes),
            sample_hashes=tuple(hashes),
        )


# -- VirusTotal -------------------------------------------------------------


class VirusTotalSource:
    """VirusTotal ``GET /files/<hash>`` lookup — a 404 is "unknown to VT", not an error.

    Reports the vendor detection counts (``last_analysis_stats``) and the family labels
    vendors converge on (``popular_threat_classification``). The ``x-apikey`` header
    carries the API key (env-sourced, never hardcoded — R7). Lookup-only: no sample is
    submitted (upload stays off — R9).
    """

    source_name = _SOURCE_VIRUSTOTAL

    _MISSING = frozenset({404})

    def __init__(self, base_url: str, http: JsonHttpClient, api_key: str | None) -> None:
        self._base = base_url.rstrip("/")
        self._http = http
        self._api_key = api_key

    def lookup(self, file_hash: str) -> SourceReport:
        """Look *file_hash* up in VirusTotal and normalize the ``/files/<hash>`` answer.

        A 404 status yields a ``present=False`` report (the hash is unknown to VT — a
        finding, not a failure). A 200 is parsed for detection stats and family labels; an
        unexpected 200 shape raises :class:`DataSourceError` rather than a silent empty hit.
        """
        if not self._api_key:
            raise DataSourceError("VirusTotal lookup requires VIRUSTOTAL_API_KEY (none provided)")
        url = f"{self._base}/files/{file_hash}"
        # Pin IPv4 for this host: VirusTotal's IPv6 endpoint hangs on some networks (§14).
        with pin_ipv4(urlsplit(self._base).hostname):
            status_code, payload = self._http.get_json_or_status(
                url, extra_headers={"x-apikey": self._api_key}, missing_statuses=self._MISSING
            )
        if status_code == 404:
            return SourceReport(
                source=self.source_name, present=False, status="not_found", families=()
            )
        attributes = self._attributes(payload, file_hash)
        stats = attributes.get("last_analysis_stats")
        detections = self._detections(stats)
        families, threat_label = self._families(attributes)
        metadata: dict[str, Any] = {
            "suggested_threat_label": threat_label,
            "meaningful_name": attributes.get("meaningful_name"),
        }
        return SourceReport(
            source=self.source_name,
            present=True,
            status="found",
            families=families,
            detections=detections,
            metadata=metadata,
        )

    @staticmethod
    def _attributes(payload: Any, file_hash: str) -> dict[str, Any]:  # noqa: ANN401
        if not isinstance(payload, dict):
            raise DataSourceError(f"VirusTotal returned a non-object body for {file_hash}")
        data = payload.get("data")
        if not isinstance(data, dict) or not isinstance(data.get("attributes"), dict):
            raise DataSourceError(f"unexpected VirusTotal /files shape for {file_hash}")
        attributes: dict[str, Any] = data["attributes"]
        return attributes

    @staticmethod
    def _detections(stats: Any) -> dict[str, int]:  # noqa: ANN401 (VT stats shape is API-specific)
        if not isinstance(stats, dict):
            return {}
        keys = ("malicious", "suspicious", "harmless", "undetected", "timeout")
        return {k: int(stats[k]) for k in keys if isinstance(stats.get(k), int)}

    def _families(self, attributes: dict[str, Any]) -> tuple[tuple[SourceFamily, ...], str | None]:
        classification = attributes.get("popular_threat_classification")
        if not isinstance(classification, dict):
            return (), None
        threat_label = classification.get("suggested_threat_label")
        threat_label = threat_label if isinstance(threat_label, str) and threat_label else None
        families: list[SourceFamily] = []
        names = classification.get("popular_threat_name")
        if isinstance(names, list):
            for item in names:
                value = item.get("value") if isinstance(item, dict) else None
                if isinstance(value, str) and value.strip():
                    families.append(
                        SourceFamily(
                            name=value.strip(),
                            source=self.source_name,
                            basis="VirusTotal vendor consensus (popular_threat_name)",
                        )
                    )
        # Fall back to the suggested label only when no structured family name is present,
        # so a family is never dropped just because the corpus lacks the richer field.
        if not families and threat_label:
            families.append(
                SourceFamily(
                    name=threat_label,
                    source=self.source_name,
                    basis="VirusTotal vendor consensus (suggested_threat_label)",
                )
            )
        return tuple(families), threat_label


# -- caching ----------------------------------------------------------------


def _family_to_dict(family: SourceFamily) -> dict[str, Any]:
    return {"name": family.name, "source": family.source, "basis": family.basis}


def _family_from_dict(data: dict[str, Any]) -> SourceFamily:
    return SourceFamily(name=data["name"], source=data["source"], basis=data["basis"])


def report_to_dict(report: SourceReport) -> dict[str, Any]:
    """Serialize a :class:`SourceReport` to a JSON-safe dict for the cache."""
    return {
        "source": report.source,
        "present": report.present,
        "status": report.status,
        "families": [_family_to_dict(f) for f in report.families],
        "detections": report.detections,
        "metadata": report.metadata,
    }


def report_from_dict(data: dict[str, Any]) -> SourceReport:
    """Reconstruct a :class:`SourceReport` from :func:`report_to_dict` output."""
    return SourceReport(
        source=data["source"],
        present=data["present"],
        status=data["status"],
        families=tuple(_family_from_dict(f) for f in data.get("families", [])),
        detections=data.get("detections"),
        metadata=data.get("metadata"),
    )


class CachingReputationSource:
    """Wrap a backend with on-disk caching so a re-run makes zero network calls.

    A cache hit reconstructs the report from disk and never calls the wrapped backend (so
    the rate limiter inside the backend's HTTP client is never touched on a hit). Only a
    real miss delegates to ``inner``. A "not present" answer is cached too, so a hash
    unknown to a source is not re-queried on every re-run.
    """

    def __init__(self, inner: ReputationSource, cache: ResponseCache) -> None:
        self._inner = inner
        self._cache = cache
        self.source_name = inner.source_name

    def lookup(self, file_hash: str) -> SourceReport:
        key = cache_key(self._inner.source_name, "lookup", file_hash)
        cached = self._cache.get(key)
        if cached is not None:
            return report_from_dict(cached)
        report = self._inner.lookup(file_hash)
        self._cache.put(key, report_to_dict(report))
        return report
