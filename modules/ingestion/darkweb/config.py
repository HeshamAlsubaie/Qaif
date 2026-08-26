"""Configuration for the darkweb module: feed egress, isolation, and the flags.

FEEDS ONLY (Q4). The default source is the **static JSON mirror** at
``data.ransomware.live`` (keyless, CORS-open, un-gated nginx). The old REST host
``api.ransomware.live`` is deliberately kept OUT of the active path and OUT of the
allowlist: it sits behind Cloudflare bot protection and answers any non-browser
client with an HTTP 202 + JS challenge instead of JSON, so a plain HTTP connector
retrieves zero data (see docs/ENVIRONMENT.md §14). The static mirror is the
forensically correct source: stable JSON, hashable, citable.

Direct onion access is a config flag that is *rejected*, not honoured — this build
does not implement it.

``allowed_hosts`` is the network-isolation allowlist: the feed client will reach
only these hosts and nothing else, so it can never be pointed at the evidence
store. It deliberately does not (and must not) contain the MinIO/evidence host,
nor the Cloudflare-gated ``api.ransomware.live`` REST host.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

# The default source (keyless static JSON mirror) and the single host the egress
# may reach. api.ransomware.live is intentionally absent — it is Cloudflare-gated
# and never serves JSON to this connector.
DEFAULT_FEED_BASE_URL = "https://data.ransomware.live"
DEFAULT_ALLOWED_HOSTS: frozenset[str] = frozenset({"data.ransomware.live"})

_TRUTHY = frozenset({"1", "true", "yes", "on"})


@dataclass(frozen=True)
class DarkwebConfig:
    """Runtime configuration for :class:`~modules.ingestion.darkweb.module.DarkwebModule`.

    * ``feed_base_url`` / ``allowed_hosts`` — the read-only feed egress (the static
      mirror). The evidence-store host is never in the allowlist (network
      isolation), and neither is the Cloudflare-gated REST host.
    * ``direct_onion_access`` — if True the module RAISES; this build is feeds-only.
    * ``default_confidence`` — every emitted item is probabilistic (R4); the feed
      does not supply a confidence, so a conservative default is assigned.
    * ``api_key`` — optional; the static mirror needs none.
    """

    feed_base_url: str = DEFAULT_FEED_BASE_URL
    allowed_hosts: frozenset[str] = field(default_factory=lambda: DEFAULT_ALLOWED_HOSTS)
    direct_onion_access: bool = False
    legal_authorization: str | None = None
    default_confidence: float = 0.5
    timeout_seconds: float = 30.0
    api_key: str | None = None
    # Caching is mandatory: a re-run of the same lookup must not re-fetch the
    # multi-megabyte static dumps. ``cache_dir`` None selects a per-user default dir.
    cache_dir: Path | None = None
    cache_ttl_seconds: int = 86_400
    min_query_interval_seconds: float = 1.0
    max_retries: int = 3

    @classmethod
    def from_env(cls) -> DarkwebConfig:
        """Build config from the environment (R7). Direct-access flag is read but
        only ever leads to a raise; it is never a way to silently enable access."""
        cache = os.environ.get("DARKWEB_CACHE_DIR")
        return cls(
            feed_base_url=os.environ.get("DARKWEB_FEED_URL") or DEFAULT_FEED_BASE_URL,
            direct_onion_access=os.environ.get("DARKWEB_DIRECT_ONION", "").strip().lower()
            in _TRUTHY,
            legal_authorization=os.environ.get("DARKWEB_LEGAL_AUTHORIZATION") or None,
            default_confidence=float(os.environ.get("DARKWEB_DEFAULT_CONFIDENCE", "0.5")),
            timeout_seconds=float(os.environ.get("DARKWEB_TIMEOUT", "30")),
            api_key=os.environ.get("DARKWEB_API_KEY") or None,
            cache_dir=Path(cache) if cache else None,
            cache_ttl_seconds=int(os.environ.get("DARKWEB_CACHE_TTL_SECONDS", "86400")),
            min_query_interval_seconds=float(os.environ.get("DARKWEB_MIN_INTERVAL", "1.0")),
            max_retries=int(os.environ.get("DARKWEB_MAX_RETRIES", "3")),
        )
