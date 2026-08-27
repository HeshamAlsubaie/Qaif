"""A read-only JSON HTTP client for public block explorers and reputation APIs.

Methods: :meth:`JsonHttpClient.get_json`, :meth:`JsonHttpClient.post_json`,
:meth:`JsonHttpClient.post_form`, and :meth:`JsonHttpClient.get_json_or_status`.
The POST paths exist solely because some read APIs model a *read* as a ``POST``
with a body — an explorer gateway (e.g. Blockchain.com's authenticated
``explorer-gateway-kt``) carries a JSON body, while abuse.ch MalwareBazaar's
lookup carries a form body — neither mutates remote state, uploads evidence, or
writes anything; each is a query that happens to carry its parameters in a body
rather than a query string. No PUT/DELETE/upload path exists, matching the
darkweb egress's read-only shape.

:meth:`get_json_or_status` exists for a read API where a specific HTTP error
status is a *meaningful answer* rather than a failure — VirusTotal returns HTTP
404 to mean "this hash is unknown to us", which is a finding, not an error. It
returns the parsed body together with the status so the caller can branch on a
declared ``missing_statuses`` set instead of treating the 404 as a fault.

Every method is rate-limited (every real call passes through the injected
:class:`~modules.analysis.crypto.cache.RateLimiter`) and backs off on HTTP 429,
retrying up to ``max_retries`` times before surfacing a
:class:`~modules.analysis.crypto.errors.RateLimitedError`.

External lookups are logged and consent-gated at the module boundary (R9); this
client is the sole network egress the backends use.
"""

from __future__ import annotations

import json
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

from .cache import RateLimiter
from .errors import DataSourceError, RateLimitedError

_HEADERS = {"Accept": "application/json", "User-Agent": "qaif-crypto/1.0"}


class JsonHttpClient:
    """Rate-limited, read-only JSON client (GET, POST-as-query, POST-form) with 429 back-off."""

    def __init__(
        self,
        timeout_seconds: float,
        limiter: RateLimiter,
        max_retries: int = 3,
        backoff_base_seconds: float = 1.0,
        opener: urllib.request.OpenerDirector | None = None,
    ) -> None:
        self._timeout = timeout_seconds
        self._limiter = limiter
        self._max_retries = max_retries
        self._backoff_base = backoff_base_seconds
        # A fresh, dedicated opener — shares no pool or config with any other client. A
        # caller may inject one (e.g. the classifier pins IPv4 for hosts whose IPv6
        # endpoints hang — docs/ENVIRONMENT.md §14); the default is the stock opener, so
        # no other module's networking changes.
        self._opener = opener if opener is not None else urllib.request.build_opener()

    def get_json(self, url: str) -> Any:  # noqa: ANN401 (explorer JSON shape is backend-specific)
        """GET *url* and parse JSON, throttled and with 429 back-off. Read-only.

        Raises :class:`RateLimitedError` if throttling persists past ``max_retries``
        and :class:`DataSourceError` for any other network or parse failure — a hop
        that could not be read is never returned as an empty success.
        """
        return self._request("GET", url, None, None)

    def post_json(
        self,
        url: str,
        body: dict[str, Any],
        extra_headers: dict[str, str] | None = None,
    ) -> Any:  # noqa: ANN401 (gateway JSON shape is backend-specific)
        """POST *body* as JSON to *url* and parse the JSON reply, throttled with 429 back-off.

        This is a read query carried in a body (see the module docstring), not a
        state change. *extra_headers* carries per-call headers such as an
        ``X-Explorer-Auth-Key`` API key (env-sourced, never hardcoded — R7). Raises
        the same errors as :meth:`get_json`.
        """
        data = json.dumps(body).encode("utf-8")
        headers = {**_HEADERS, "Content-Type": "application/json", **(extra_headers or {})}
        return self._request("POST", url, data, headers)

    def post_form(
        self,
        url: str,
        fields: dict[str, str],
        extra_headers: dict[str, str] | None = None,
    ) -> Any:  # noqa: ANN401 (reputation API JSON shape is backend-specific)
        """POST *fields* as an ``application/x-www-form-urlencoded`` body and parse the JSON reply.

        A read query carried in a form body (abuse.ch MalwareBazaar models its lookup this
        way), not a state change — no evidence is uploaded. *extra_headers* carries a
        per-call header such as an ``Auth-Key`` API key (env-sourced, never hardcoded — R7).
        Throttled with 429 back-off; raises the same errors as :meth:`get_json`.
        """
        data = urllib.parse.urlencode(fields).encode("utf-8")
        headers = {
            **_HEADERS,
            "Content-Type": "application/x-www-form-urlencoded",
            **(extra_headers or {}),
        }
        return self._request("POST", url, data, headers)

    def get_json_or_status(
        self,
        url: str,
        *,
        extra_headers: dict[str, str] | None = None,
        missing_statuses: frozenset[int] = frozenset(),
    ) -> tuple[int, Any]:
        """GET *url* and return ``(status_code, parsed_body)``, throttled with 429 back-off.

        For an HTTP error whose status is in *missing_statuses*, the status and the parsed
        error body (or ``None`` if the body is empty/non-JSON) are RETURNED rather than
        raised — used where a status is a meaningful "not found" answer, not a failure
        (VirusTotal answers HTTP 404 to mean "hash unknown to us", which is a finding). A
        429 still backs off/raises; any other error status raises :class:`DataSourceError`.
        """
        headers = {**_HEADERS, **(extra_headers or {})}
        return self._perform("GET", url, None, headers, missing_statuses)

    def _request(
        self,
        method: str,
        url: str,
        data: bytes | None,
        headers: dict[str, str] | None,
    ) -> Any:  # noqa: ANN401 (explorer JSON shape is backend-specific)
        """Shared throttled request loop for the payload-only GET/POST/POST-form methods."""
        _status, payload = self._perform(method, url, data, headers, frozenset())
        return payload

    def _perform(
        self,
        method: str,
        url: str,
        data: bytes | None,
        headers: dict[str, str] | None,
        missing_statuses: frozenset[int],
    ) -> tuple[int, Any]:
        """The one throttled request loop, returning ``(status, payload)``.

        A status in *missing_statuses* is returned with its parsed error body instead of
        raising (see :meth:`get_json_or_status`). The success status is read defensively
        (a stand-in response object without a ``status`` attribute is treated as 200), so
        this stays a drop-in for the historical payload-only :meth:`_request` behaviour.
        """
        attempt = 0
        while True:
            self._limiter.acquire()
            request = urllib.request.Request(  # noqa: S310 (https read-only query, no local scheme)
                url,
                data=data,
                method=method,
                headers=headers if headers is not None else dict(_HEADERS),
            )
            try:
                with self._opener.open(request, timeout=self._timeout) as response:
                    status = getattr(response, "status", 200)
                    return status, json.loads(response.read().decode("utf-8"))
            except urllib.error.HTTPError as exc:
                if exc.code == 429 and attempt < self._max_retries:
                    self._limiter.backoff(self._backoff_base * (2**attempt))
                    attempt += 1
                    continue
                if exc.code == 429:
                    raise RateLimitedError(
                        f"rate limited by {url} after {attempt} retries"
                    ) from exc
                if exc.code in missing_statuses:
                    return exc.code, self._error_body(exc)
                raise DataSourceError(f"HTTP {exc.code} reading {url}: {exc}") from exc
            except (OSError, ValueError) as exc:
                raise DataSourceError(f"failed to read {url}: {exc}") from exc

    @staticmethod
    def _error_body(exc: urllib.error.HTTPError) -> Any:  # noqa: ANN401 (error JSON is API-specific)
        """Parse an HTTP error's response body as JSON, or ``None`` if empty/non-JSON.

        A "not found" answer that carries a JSON body (e.g. VirusTotal's ``{"error": ...}``)
        is returned so the caller can log it; an empty or non-JSON body yields ``None``,
        which the caller reads simply as "the resource was absent".
        """
        try:
            raw = exc.read()
        except (OSError, ValueError):
            return None
        if not raw:
            return None
        try:
            return json.loads(raw.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            return None
