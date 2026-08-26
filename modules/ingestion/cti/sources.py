"""CTI source seam: MISP (primary) and OpenCTI (optional), behind one interface.

The module depends on the :class:`CtiSource` protocol, not on PyMISP/pycti, so
unit tests inject sources that return fixture STIX bundles and the mapping/boundary
logic is tested without a live server. Every source returns a **STIX 2.1 bundle**
(a plain dict) — STIX is the interchange format; nothing downstream knows which
source produced it.

Real sources bind to their client libraries lazily (optional dependencies) and are
exercised only by the marked integration test, so their network code is excluded
from coverage. Each real source is wrapped in :class:`CachingSource`, which caches
results and throttles real calls (req 7).
"""

from __future__ import annotations

from pathlib import Path
from typing import Any, Protocol, runtime_checkable

from .cache import QueryCache, RateLimiter, cache_key
from .config import CtiConfig
from .errors import CtiConfigError, CtiSourceError

_EMPTY_BUNDLE: dict[str, Any] = {"type": "bundle", "objects": []}


@runtime_checkable
class CtiSource(Protocol):
    """Queries a CTI source for *value* and returns a STIX 2.1 bundle dict."""

    name: str

    def query(self, entity_type: str, value: str) -> dict[str, Any]: ...


class CachingSource:
    """Wrap a source with on-disk caching and rate limiting.

    A cache hit returns immediately and never counts against the rate limit, so a
    re-run does not re-query (req 7). Only a real miss acquires the limiter and
    calls the wrapped source.
    """

    def __init__(self, inner: CtiSource, cache: QueryCache, limiter: RateLimiter) -> None:
        self._inner = inner
        self._cache = cache
        self._limiter = limiter
        self.name = inner.name

    def query(self, entity_type: str, value: str) -> dict[str, Any]:
        key = cache_key(self._inner.name, entity_type, value)
        cached = self._cache.get(key)
        if cached is not None:
            return cached
        self._limiter.acquire()
        bundle = self._inner.query(entity_type, value)
        self._cache.put(key, bundle)
        return bundle


class MispSource:
    """Primary source: a self-hosted MISP queried via PyMISP (STIX 2.1 export)."""

    name = "misp"

    def __init__(self, url: str, key: str, verify_tls: bool = True) -> None:
        self._url = url
        self._key = key
        self._verify_tls = verify_tls

    def query(self, entity_type: str, value: str) -> dict[str, Any]:  # pragma: no cover
        try:
            from pymisp import PyMISP  # noqa: PLC0415 (lazy optional dependency)
        except ImportError as exc:
            raise CtiSourceError("pymisp is not installed; install the 'cti' extra") from exc
        misp = PyMISP(self._url, self._key, ssl=self._verify_tls)
        result = misp.search(
            controller="attributes", value=value, return_format="stix2", pythonify=False
        )
        if isinstance(result, dict) and result.get("type") == "bundle":
            return result
        return dict(_EMPTY_BUNDLE)


class OpenCtiSource:
    """Optional source: OpenCTI queried via pycti. Absent OpenCTI is never fatal."""

    name = "opencti"

    def __init__(self, url: str, token: str) -> None:
        self._url = url
        self._token = token

    def query(self, entity_type: str, value: str) -> dict[str, Any]:  # pragma: no cover
        try:
            from pycti import OpenCTIApiClient  # noqa: PLC0415 (lazy optional dependency)
        except ImportError as exc:
            raise CtiSourceError("pycti is not installed; install the 'cti' extra") from exc
        client = OpenCTIApiClient(self._url, self._token)
        observable = client.stix_cyber_observable.read(
            filters={
                "mode": "and",
                "filters": [{"key": "value", "values": [value]}],
                "filterGroups": [],
            }
        )
        if not observable:
            return dict(_EMPTY_BUNDLE)
        bundle = client.stix2.export_entity("Stix-Cyber-Observable", observable["id"])
        return bundle if isinstance(bundle, dict) else dict(_EMPTY_BUNDLE)


def build_sources(config: CtiConfig) -> list[CachingSource]:  # pragma: no cover
    """Build the configured, cache-wrapped sources (MISP required, OpenCTI optional).

    Exercised by the integration test; unit tests inject sources directly.
    """
    if not (config.misp_url and config.misp_key):
        raise CtiConfigError("MISP is not configured (set MISP_URL and MISP_KEY)")
    cache_dir = config.cache_dir or Path.home() / ".cache" / "qaif-cti"
    cache = QueryCache(cache_dir, config.cache_ttl_seconds)
    limiter = RateLimiter(config.min_query_interval_seconds)
    sources: list[CachingSource] = [
        CachingSource(
            MispSource(config.misp_url, config.misp_key, config.misp_verify_tls), cache, limiter
        )
    ]
    if config.opencti_configured:
        assert config.opencti_url is not None and config.opencti_token is not None
        sources.append(
            CachingSource(OpenCtiSource(config.opencti_url, config.opencti_token), cache, limiter)
        )
    return sources
