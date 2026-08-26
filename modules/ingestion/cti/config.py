"""Configuration for the CTI module: source credentials, caching, rate limiting.

MISP's own API key is *configuration for a self-hosted service*, not a
third-party account — but it is still a credential, so its value lives only in
the environment (R7); the name appears in .env.example. OpenCTI is optional: if
its URL/token are unset the module runs on MISP alone.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

_TRUTHY = frozenset({"1", "true", "yes", "on"})


@dataclass(frozen=True)
class CtiConfig:
    """Runtime configuration for :class:`~modules.ingestion.cti.module.CtiModule`.

    * ``misp_url`` / ``misp_key`` — the self-hosted MISP endpoint and its API key.
    * ``opencti_url`` / ``opencti_token`` — optional; absent means MISP-only.
    * ``cache_dir`` / ``cache_ttl_seconds`` — a re-run must not re-query (req 7).
    * ``min_query_interval_seconds`` — throttle: free tiers and self-hosted MISP
      both rate-limit.
    """

    misp_url: str | None = None
    misp_key: str | None = None
    misp_verify_tls: bool = True
    opencti_url: str | None = None
    opencti_token: str | None = None
    cache_dir: Path | None = None
    cache_ttl_seconds: int = 86400
    min_query_interval_seconds: float = 1.0

    @property
    def opencti_configured(self) -> bool:
        """OpenCTI is usable only when both URL and token are present."""
        return bool(self.opencti_url and self.opencti_token)

    @classmethod
    def from_env(cls) -> CtiConfig:
        """Build config from the environment (values never hardcoded, R7)."""
        cache = os.environ.get("CTI_CACHE_DIR")
        return cls(
            misp_url=os.environ.get("MISP_URL") or None,
            misp_key=os.environ.get("MISP_KEY") or None,
            misp_verify_tls=os.environ.get("MISP_VERIFY_TLS", "true").strip().lower() in _TRUTHY,
            opencti_url=os.environ.get("OPENCTI_URL") or None,
            opencti_token=os.environ.get("OPENCTI_TOKEN") or None,
            cache_dir=Path(cache) if cache else None,
            cache_ttl_seconds=int(os.environ.get("CTI_CACHE_TTL_SECONDS", "86400")),
            min_query_interval_seconds=float(os.environ.get("CTI_MIN_QUERY_INTERVAL", "1.0")),
        )
