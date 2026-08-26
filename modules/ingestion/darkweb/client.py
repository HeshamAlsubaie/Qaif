"""The darkweb feed client: a dedicated, read-only, structurally isolated egress.

This is where the hard constraints are enforced *structurally*, not by policy:

* **Read-only (no interaction).** The client exposes exactly one operation,
  :meth:`DarkwebFeedClient.get_json`. There is no ``post``/``submit``/``upload``/
  ``write`` — the capability to write to an external service does not exist, so
  there is nothing to accidentally enable. (Constraint 1.)

* **Network isolation.** The client is built from a feed-host allowlist and a
  fresh, dedicated urllib opener that shares no connection, credential, or base
  configuration with the evidence store's MinIO client. It refuses any URL whose
  host is not an allowlisted feed host, so it cannot be pointed at the evidence
  store. It is not, and cannot be constructed from, a MinIO client.
  (Constraint 4.)

* **Cached and rate-limited.** The static mirror serves multi-megabyte JSON dumps,
  so a re-run of the same request hits the on-disk cache and makes **zero** network
  calls; real calls are rate-limited and back off on HTTP 429. (Caching is
  mandatory, not optional.)

The actual network read is the only thing this module does over the wire, and it
fetches feed *metadata* JSON only — never leaked content (Constraint 2 lives in
the module, which never asks this client for a content URL).
"""

from __future__ import annotations

import json
import urllib.error
import urllib.request
from typing import Protocol, runtime_checkable
from urllib.parse import urlsplit

from .cache import RateLimiter, ResponseCache, cache_key
from .errors import FeedError, NetworkIsolationError


@runtime_checkable
class FeedClient(Protocol):
    """Reads JSON from an allowlisted feed URL. The whole surface is one method."""

    def get_json(self, url: str) -> object: ...


class DarkwebFeedClient:
    """Dedicated read-only HTTP egress for darkweb feeds (see module docstring).

    Caching and rate limiting are optional collaborators (injected): unit tests
    that exercise the raw transport pass neither, while the module wires both so a
    re-run is served from disk and real calls are throttled.
    """

    def __init__(
        self,
        allowed_hosts: frozenset[str],
        timeout_seconds: float,
        api_key: str | None = None,
        cache: ResponseCache | None = None,
        limiter: RateLimiter | None = None,
        max_retries: int = 3,
        backoff_base_seconds: float = 1.0,
    ) -> None:
        self._allowed_hosts = allowed_hosts
        self._timeout = timeout_seconds
        self._api_key = api_key
        self._cache = cache
        self._limiter = limiter
        self._max_retries = max_retries
        self._backoff_base = backoff_base_seconds
        # A fresh, dedicated opener — not the evidence store's client, and sharing
        # no connection pool or configuration with it.
        self._opener = urllib.request.build_opener()

    def get_json(self, url: str) -> object:
        """GET *url* (an allowlisted feed URL) and parse JSON. Read-only.

        A cache hit returns immediately without any network call. On a miss, the
        call is rate-limited and retried with exponential back-off on HTTP 429.

        Raises :class:`NetworkIsolationError` if the host is not an allowlisted
        feed host — this is what makes the evidence store unreachable from here —
        and :class:`FeedError` for any other network or parse failure.
        """
        host = urlsplit(url).hostname
        if host is None or host not in self._allowed_hosts:
            raise NetworkIsolationError(
                f"host {host!r} is not an allowlisted feed host; the darkweb egress cannot "
                f"reach non-feed hosts (allowed: {sorted(self._allowed_hosts)})"
            )
        key = cache_key(url)
        if self._cache is not None:
            cached = self._cache.get(key)
            if cached is not None:
                return cached

        headers = {"Accept": "application/json", "User-Agent": "qaif-darkweb/1.0"}
        if self._api_key:
            headers["X-API-KEY"] = self._api_key
        attempt = 0
        while True:
            if self._limiter is not None:
                self._limiter.acquire()
            request = urllib.request.Request(url, method="GET", headers=headers)  # noqa: S310 (host allowlisted above)
            try:
                with self._opener.open(request, timeout=self._timeout) as response:
                    payload = json.loads(response.read().decode("utf-8"))
            except urllib.error.HTTPError as exc:
                if exc.code == 429 and attempt < self._max_retries:
                    if self._limiter is not None:
                        self._limiter.backoff(self._backoff_base * (2**attempt))
                    attempt += 1
                    continue
                raise FeedError(f"failed to read feed {url}: HTTP {exc.code} {exc}") from exc
            except (OSError, ValueError) as exc:
                raise FeedError(f"failed to read feed {url}: {exc}") from exc
            if self._cache is not None:
                self._cache.put(key, payload)
            return payload
