"""Caching and rate limiting for the keyless data.ransomware.live static mirror.

The mirror serves large JSON dumps, so a re-run of the same lookup must hit
disk, not the network. Two independent mechanisms, mirroring the crypto module's
cache (kept module-local so the darkweb egress owns its own caching):

* :class:`ResponseCache` — on-disk JSON cache keyed by request URL with a TTL. A
  hit returns immediately and never touches the network (so it never counts
  against the rate limit).
* :class:`RateLimiter` — a minimum interval between *real* calls, with a
  :meth:`~RateLimiter.backoff` used on HTTP 429.

Both take injectable clocks/sleep so tests are deterministic and never sleep.
"""

from __future__ import annotations

import hashlib
import json
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any


def cache_key(url: str) -> str:
    """A stable, filesystem-safe key for one request URL."""
    return hashlib.sha256(url.encode("utf-8")).hexdigest()


class ResponseCache:
    """On-disk JSON cache of parsed feed responses with a per-entry TTL."""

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
