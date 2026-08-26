"""Caching and rate limiting for blockchain queries (mandatory, not optional).

Free-tier explorers throttle hard, so a re-run of the same trace must hit cache
and make **zero** network calls. Two independent mechanisms:

* :class:`ResponseCache` — on-disk JSON cache keyed by ``(backend, kind, value)``
  with a TTL. A hit returns immediately and never touches the network.
* :class:`RateLimiter` — a minimum interval between *real* calls, with a cache hit
  never counting against it. Backs off on demand (HTTP 429) in the HTTP client.

Both take injectable clocks/sleep so tests are deterministic and never sleep.
This mirrors :mod:`modules.ingestion.cti.cache`, kept module-local so the crypto
module owns its own cache semantics.
"""

from __future__ import annotations

import hashlib
import json
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any


def cache_key(backend: str, kind: str, value: str) -> str:
    """A stable, filesystem-safe key for one ``(backend, kind, value)`` query."""
    return hashlib.sha256(f"{backend}|{kind}|{value}".encode()).hexdigest()


class ResponseCache:
    """On-disk JSON cache of parsed blockchain responses with a per-entry TTL."""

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

    def get(self, key: str) -> Any | None:  # noqa: ANN401 (cached payloads are arbitrary JSON)
        """Return the cached payload for *key*, or ``None`` if missing or expired."""
        path = self._dir / f"{key}.json"
        if not path.is_file():
            return None
        record = json.loads(path.read_text(encoding="utf-8"))
        if self._clock() - record["stored_at"] > self._ttl:
            return None
        return record["payload"]

    def put(self, key: str, payload: Any) -> None:  # noqa: ANN401 (cached payloads are arbitrary JSON)
        path = self._dir / f"{key}.json"
        record = {"stored_at": self._clock(), "payload": payload}
        path.write_text(json.dumps(record), encoding="utf-8")


class RateLimiter:
    """Enforce a minimum interval between real calls (throttle protection)."""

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

    def backoff(self, seconds: float) -> None:
        """Sleep *seconds* after a throttle response (HTTP 429) and reset the clock."""
        if seconds > 0:
            self._sleep(seconds)
        self._last = self._clock()
