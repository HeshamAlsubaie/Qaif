"""The Wazuh Indexer source — structurally read-only: it can ONLY ``_search``.

QAIF reads alerts FROM Wazuh and NEVER writes TO it. That property is enforced STRUCTURALLY, not by
policy: the transport seam (:class:`WazuhTransport`) exposes a SINGLE ``search`` operation and no
index/update/delete method exists, so no write capability can be reached even by accident (the same
"the capability is absent" design as the sandbox client's no-raw-download transport).

The source builds an OpenSearch ``_search`` request — the current-alerts index expression (with the
stale ``2025.*`` indices excluded), sorted newest-first, size-capped, with optional severity / agent
/ time-window filters — and returns the raw hits. Failures are typed (:mod:`.errors`) so the module
can degrade to a clean "unavailable" feed; the source itself never crashes the caller.
"""

from __future__ import annotations

import base64
import json
import urllib.error
import urllib.request
from datetime import UTC, datetime
from typing import Any, Protocol, runtime_checkable
from urllib.parse import quote

from .config import WazuhConfig
from .errors import WazuhAuthError, WazuhNotConfiguredError, WazuhUnavailableError

# The one read endpoint this source ever hits. There is deliberately no _bulk/_doc/_update path.
_SEARCH_ENDPOINT = "_search"
# Index-expression safe characters: keep the pattern's *, comma (multi-target) and - (negative)
# literal in the URL path rather than percent-encoding them.
_INDEX_SAFE = "*,-"


@runtime_checkable
class WazuhTransport(Protocol):
    """The source's view of the network: a SINGLE JSON ``_search`` POST.

    There is deliberately no write method (index/update/delete) on this surface — the capability to
    mutate Wazuh does not exist, so no source method can reach it. Read-only by construction.
    """

    def search(
        self,
        url: str,
        body: dict[str, Any],
        *,
        auth: tuple[str, str],
        verify_tls: bool,
        timeout: float,
    ) -> dict[str, Any]: ...


class HttpWazuhTransport:
    """Concrete HTTP transport: basic-auth ``_search`` POST, TLS per config, JSON only.

    A dedicated urllib opener that shares nothing with the evidence store. The credentials ride in
    the ``Authorization: Basic`` header (never a URL/query). Only ONE operation exists — a JSON
    search POST — so there is no reachable write path. Network code, exercised only against a live
    Indexer, is excluded from coverage.
    """

    def search(  # pragma: no cover - real network I/O, exercised only against a live Indexer
        self,
        url: str,
        body: dict[str, Any],
        *,
        auth: tuple[str, str],
        verify_tls: bool,
        timeout: float,
    ) -> dict[str, Any]:
        import ssl  # noqa: PLC0415 (only needed for the real network path)

        user, password = auth
        token = base64.b64encode(f"{user}:{password}".encode()).decode("ascii")
        data = json.dumps(body).encode("utf-8")
        request = urllib.request.Request(  # noqa: S310 (https Indexer API; host from config)
            url,
            data=data,
            method="POST",
            headers={
                "Authorization": f"Basic {token}",
                "Content-Type": "application/json",
                "Accept": "application/json",
                "User-Agent": "qaif-wazuh/1.0",
            },
        )
        # The TLS context rides on an HTTPSHandler (not open()); off by config for the Indexer's
        # self-signed cert. A dedicated opener, sharing nothing with the evidence store.
        handlers: list[urllib.request.BaseHandler] = []
        if url.lower().startswith("https") and not verify_tls:
            context = ssl.create_default_context()
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
            handlers.append(urllib.request.HTTPSHandler(context=context))
        opener = urllib.request.build_opener(*handlers)
        try:
            with opener.open(request, timeout=timeout) as response:
                raw = response.read().decode("utf-8")
        except urllib.error.HTTPError as exc:
            if exc.code in (401, 403):
                raise WazuhAuthError(
                    f"Wazuh Indexer rejected credentials (HTTP {exc.code})"
                ) from exc
            raise WazuhUnavailableError(f"Wazuh Indexer error (HTTP {exc.code})") from exc
        except (OSError, ValueError) as exc:
            raise WazuhUnavailableError(f"Wazuh Indexer unreachable: {exc}") from exc
        try:
            parsed = json.loads(raw) if raw else {}
        except ValueError as exc:
            raise WazuhUnavailableError("Wazuh Indexer returned a non-JSON body") from exc
        if not isinstance(parsed, dict):
            raise WazuhUnavailableError("Wazuh Indexer returned an unexpected body shape")
        return parsed


class WazuhSource:
    """Query the Wazuh Indexer for recent alerts — read-only (``_search`` only)."""

    name = "wazuh"

    def __init__(self, config: WazuhConfig, transport: WazuhTransport | None = None) -> None:
        self._config = config
        # The real HTTP transport is built lazily so a dormant/injected source needs no network dep.
        self._transport = transport

    def search(
        self,
        *,
        size: int,
        min_level: int | None = None,
        agent: str | None = None,
        since: datetime | None = None,
        until: datetime | None = None,
    ) -> list[dict[str, Any]]:
        """Return the raw alert hits (newest first), from the current (non-stale) indices only.

        Read-only: issues exactly ONE ``_search`` POST via the transport (it has no write method).
        Raises a typed :class:`~.errors.WazuhError` on any failure so the module degrades cleanly.
        """
        if not self._config.configured:
            raise WazuhNotConfiguredError("Wazuh source is not configured (URL/user/password)")
        assert self._config.url is not None  # narrowed by `configured`
        assert self._config.user is not None and self._config.password is not None

        base = self._config.url.rstrip("/")
        index = quote(self._config.index_expression, safe=_INDEX_SAFE)
        url = f"{base}/{index}/{_SEARCH_ENDPOINT}"
        body = self._build_query(size, min_level, agent, since, until)

        transport = self._transport or HttpWazuhTransport()
        response = transport.search(
            url,
            body,
            auth=(self._config.user, self._config.password),
            verify_tls=self._config.verify_tls,
            timeout=self._config.timeout_seconds,
        )
        hits_container = response.get("hits")
        raw_hits = hits_container.get("hits") if isinstance(hits_container, dict) else None
        if not isinstance(raw_hits, list):
            return []
        return [hit for hit in raw_hits if isinstance(hit, dict)]

    @staticmethod
    def _build_query(
        size: int,
        min_level: int | None,
        agent: str | None,
        since: datetime | None,
        until: datetime | None,
    ) -> dict[str, Any]:
        """Build the ``_search`` body: newest-first, size-capped, with the optional filters applied.

        A deliberately SMALL query surface (severity floor, agent, time window) — a usable landing
        feed, not a full query DSL.
        """
        filters: list[dict[str, Any]] = []
        if min_level is not None:
            filters.append({"range": {"rule.level": {"gte": min_level}}})
        if agent:
            filters.append(
                {
                    "bool": {
                        "should": [
                            {"term": {"agent.id": agent}},
                            {"term": {"agent.name": agent}},
                            {"match": {"agent.name": agent}},
                        ],
                        "minimum_should_match": 1,
                    }
                }
            )
        window: dict[str, str] = {}
        if since is not None:
            window["gte"] = _iso_utc(since)
        if until is not None:
            window["lte"] = _iso_utc(until)
        if window:
            filters.append({"range": {"@timestamp": window}})

        query: dict[str, Any] = {"bool": {"filter": filters}} if filters else {"match_all": {}}
        return {
            "size": size,
            "sort": [{"@timestamp": {"order": "desc"}}],
            "query": query,
            "track_total_hits": False,
        }


def _iso_utc(value: datetime) -> str:
    """Render *value* as an ISO-8601 UTC string (naive is assumed UTC), trailing ``Z``."""
    aware = value if value.tzinfo is not None else value.replace(tzinfo=UTC)
    return aware.astimezone(UTC).isoformat().replace("+00:00", "Z")
