"""A read-only JSON HTTP client for public block explorers.

The whole surface is one method, :meth:`JsonHttpClient.get_json` — there is no
POST/PUT/upload path, matching the darkweb egress's read-only shape. It is
rate-limited (every real call passes through the injected
:class:`~modules.analysis.crypto.cache.RateLimiter`) and backs off on HTTP 429,
retrying up to ``max_retries`` times before surfacing a
:class:`~modules.analysis.crypto.errors.RateLimitedError`.

External lookups against explorers are logged and consent-gated at the module
boundary (R9); this client is the sole network egress the backends use.
"""

from __future__ import annotations

import json
import urllib.error
import urllib.request
from typing import Any

from .cache import RateLimiter
from .errors import DataSourceError, RateLimitedError

_HEADERS = {"Accept": "application/json", "User-Agent": "qaif-crypto/1.0"}


class JsonHttpClient:
    """Rate-limited, read-only JSON GET with HTTP 429 back-off."""

    def __init__(
        self,
        timeout_seconds: float,
        limiter: RateLimiter,
        max_retries: int = 3,
        backoff_base_seconds: float = 1.0,
    ) -> None:
        self._timeout = timeout_seconds
        self._limiter = limiter
        self._max_retries = max_retries
        self._backoff_base = backoff_base_seconds
        # A fresh, dedicated opener — shares no pool or config with any other client.
        self._opener = urllib.request.build_opener()

    def get_json(self, url: str) -> Any:  # noqa: ANN401 (explorer JSON shape is backend-specific)
        """GET *url* and parse JSON, throttled and with 429 back-off. Read-only.

        Raises :class:`RateLimitedError` if throttling persists past ``max_retries``
        and :class:`DataSourceError` for any other network or parse failure — a hop
        that could not be read is never returned as an empty success.
        """
        attempt = 0
        while True:
            self._limiter.acquire()
            request = urllib.request.Request(url, method="GET", headers=dict(_HEADERS))  # noqa: S310 (https explorer URL, read-only GET)
            try:
                with self._opener.open(request, timeout=self._timeout) as response:
                    return json.loads(response.read().decode("utf-8"))
            except urllib.error.HTTPError as exc:
                if exc.code == 429 and attempt < self._max_retries:
                    self._limiter.backoff(self._backoff_base * (2**attempt))
                    attempt += 1
                    continue
                if exc.code == 429:
                    raise RateLimitedError(
                        f"rate limited by {url} after {attempt} retries"
                    ) from exc
                raise DataSourceError(f"HTTP {exc.code} reading {url}: {exc}") from exc
            except (OSError, ValueError) as exc:
                raise DataSourceError(f"failed to read {url}: {exc}") from exc
