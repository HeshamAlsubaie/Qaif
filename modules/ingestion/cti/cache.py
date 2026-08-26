"""Caching and rate limiting for CTI queries (mandatory, req 7).

A re-run must not re-query: results are cached on disk keyed by
``(source, entity_type, value)`` with a TTL. And because free tiers and
self-hosted MISP both throttle, a minimum interval is enforced between *real*
network calls (a cache hit never counts against the rate limit).

Both take injectable clocks/sleep so tests are deterministic and do not sleep.
"""

from __future__ import annotations

import hashlib
import json
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any


def cache_key(source: str, entity_type: str, value: str) -> str:
    """A stable filesystem-safe key for one source/type/value query."""
    digest = hashlib.sha256(f"{source}|{entity_type}|{value}".encode()).hexdigest()
    return digest


class QueryCache:
    """On-disk JSON cache of STIX bundles with per-entry TTL."""

    def __init__(
        self,
        directory: Path,
        ttl_seconds: int,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self._dir = directory
        self._ttl = ttl_seconds
        self._clock = clock
        self._dir.mkdir(parents=True, exist_ok=True)

    def get(self, key: str) -> dict[str, Any] | None:
        """Return the cached bundle for *key*, or None if missing or expired."""
        path = self._dir / f"{key}.json"
        if not path.is_file():
            return None
        record = json.loads(path.read_text(encoding="utf-8"))
        if self._clock() - record["stored_at"] > self._ttl:
            return None
        bundle: dict[str, Any] = record["bundle"]
        return bundle

    def put(self, key: str, bundle: dict[str, Any]) -> None:
        path = self._dir / f"{key}.json"
        record = {"stored_at": self._clock(), "bundle": bundle}
        path.write_text(json.dumps(record), encoding="utf-8")


class RateLimiter:
    """Enforce a minimum interval between calls (throttle real queries)."""

    def __init__(
        self,
        min_interval_seconds: float,
        sleep: Callable[[float], None] = time.sleep,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._min_interval = min_interval_seconds
        self._sleep = sleep
        self._clock = clock
        self._last: float | None = None

    def acquire(self) -> None:
        """Block until at least ``min_interval`` has elapsed since the last call."""
        if self._last is not None:
            wait = self._min_interval - (self._clock() - self._last)
            if wait > 0:
                self._sleep(wait)
        self._last = self._clock()
