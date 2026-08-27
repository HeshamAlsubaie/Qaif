"""Configuration for the passive-OSINT enrichment module: endpoints, keys, rate caps.

This module AGGREGATES what four named passive threat-intel sources already know about an
indicator (an IP or a domain) — it actively probes nothing. Its configuration is therefore
four *read* endpoints, their per-source rate ceilings, a shared cache, and the confidence
knobs that turn *source agreement* into a score.

Endpoints are named public defaults (mirroring the crypto/classifier precedent) and are
overridable from the environment, so a self-hosted mirror can be swapped in without a code
change. API keys come *only* from the environment (R7); their names live in ``.env.example``
with empty values and never appear in source.

Confidences are declared here because every emitted entity/attribute/finding is
probabilistic (R4). They encode the module's single scoring idea — *source agreement* on the
anonymizer signal:

* ``agreement_confidence`` — two or more sources independently assert the same anonymizer
  flag (e.g. IPQS ``tor`` and AbuseIPDB ``isTor`` both true).
* ``single_source_confidence`` — only one source asserts it (also used for a lone-source
  reputation/exposure/association finding).
* ``disagreement_confidence`` — sources contradict each other on a flag; BOTH assertions are
  still recorded (never silently pick one), the contradiction stated as a limitation.

Ordering ``agreement >= single_source >= disagreement`` is enforced at construction.
``indicator_confidence`` scores the looked-up IP/Domain entity itself: its *identity* is
certain (we looked up exactly this indicator), so it defaults to 1.0 — what is probabilistic
is the enrichment, not which indicator was queried.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

# Public default endpoints (overridable via env). Not secrets — base URLs of public APIs.
DEFAULT_SHODAN_URL = "https://api.shodan.io"
DEFAULT_OTX_URL = "https://otx.alienvault.com/api/v1"
DEFAULT_ABUSEIPDB_URL = "https://api.abuseipdb.com/api/v2"
DEFAULT_IPQUALITYSCORE_URL = "https://www.ipqualityscore.com/api"

# AbuseIPDB free tier caps maxAgeInDays; 90 is inside it. A higher value yields HTTP 402,
# which the source surfaces as a limitation rather than crashing.
DEFAULT_ABUSEIPDB_MAX_AGE_DAYS = 90

# Shodan and OTX document ~1 request/second; be a polite client for all four.
DEFAULT_MIN_INTERVAL_SECONDS = 1.0


@dataclass(frozen=True)
class OsintConfig:
    """Runtime configuration for passive enrichment across Shodan, OTX, AbuseIPDB, IPQS.

    * ``agreement_confidence`` / ``single_source_confidence`` / ``disagreement_confidence``
      — the source-agreement scoring described in the module docstring.
    * ``indicator_confidence`` — score for the looked-up IP/Domain entity (identity is
      certain; defaults to 1.0).
    * ``abuseipdb_max_age_days`` — the ``maxAgeInDays`` lookup window (kept within the free
      tier; a too-large value returns HTTP 402, handled as a limitation).
    * ``timeout_seconds`` / ``max_retries`` — HTTP timeout and 429 back-off retries.
    * ``min_interval_seconds`` — per-source throttle floor (polite ~1 req/sec).
    * ``cache_dir`` / ``cache_ttl_seconds`` — a re-run must not re-query (caching is
      mandatory and the free tiers are tiny); ``None`` selects a per-user default directory.
    * ``*_url`` — swappable endpoints.
    * ``*_api_key`` — from env only (R7).
    """

    agreement_confidence: float = 0.8
    single_source_confidence: float = 0.5
    disagreement_confidence: float = 0.35
    indicator_confidence: float = 1.0
    abuseipdb_max_age_days: int = DEFAULT_ABUSEIPDB_MAX_AGE_DAYS
    timeout_seconds: float = 30.0
    max_retries: int = 3
    min_interval_seconds: float = DEFAULT_MIN_INTERVAL_SECONDS
    cache_dir: Path | None = None
    cache_ttl_seconds: int = 86_400
    shodan_url: str = DEFAULT_SHODAN_URL
    otx_url: str = DEFAULT_OTX_URL
    abuseipdb_url: str = DEFAULT_ABUSEIPDB_URL
    ipqualityscore_url: str = DEFAULT_IPQUALITYSCORE_URL
    shodan_api_key: str | None = None
    otx_api_key: str | None = None
    abuseipdb_api_key: str | None = None
    ipqualityscore_api_key: str | None = None

    def __post_init__(self) -> None:
        """Reject an incoherent confidence configuration loudly at construction."""
        for name in (
            "agreement_confidence",
            "single_source_confidence",
            "disagreement_confidence",
            "indicator_confidence",
        ):
            value = getattr(self, name)
            if not 0.0 <= value <= 1.0:
                raise ValueError(f"{name} must be within [0, 1]; got {value}")
        if not (self.agreement_confidence >= self.single_source_confidence):
            raise ValueError(
                "agreement_confidence must be >= single_source_confidence: agreement between "
                "two independent sources is stronger evidence than a single source"
            )
        if not (self.single_source_confidence >= self.disagreement_confidence):
            raise ValueError(
                "single_source_confidence must be >= disagreement_confidence: sources "
                "contradicting each other is weaker than one source asserting a flag"
            )
        if self.abuseipdb_max_age_days < 1:
            raise ValueError("abuseipdb_max_age_days must be >= 1")

    @classmethod
    def from_env(cls) -> OsintConfig:
        """Build config from the environment (keys and endpoints; values never hardcoded, R7)."""
        cache = os.environ.get("OSINT_CACHE_DIR")
        return cls(
            agreement_confidence=float(os.environ.get("OSINT_AGREEMENT_CONFIDENCE", "0.8")),
            single_source_confidence=float(os.environ.get("OSINT_SINGLE_SOURCE_CONFIDENCE", "0.5")),
            disagreement_confidence=float(os.environ.get("OSINT_DISAGREEMENT_CONFIDENCE", "0.35")),
            indicator_confidence=float(os.environ.get("OSINT_INDICATOR_CONFIDENCE", "1.0")),
            abuseipdb_max_age_days=int(
                os.environ.get("OSINT_ABUSEIPDB_MAX_AGE_DAYS", str(DEFAULT_ABUSEIPDB_MAX_AGE_DAYS))
            ),
            timeout_seconds=float(os.environ.get("OSINT_TIMEOUT", "30")),
            max_retries=int(os.environ.get("OSINT_MAX_RETRIES", "3")),
            min_interval_seconds=float(os.environ.get("OSINT_MIN_INTERVAL", "1.0")),
            cache_dir=Path(cache) if cache else None,
            cache_ttl_seconds=int(os.environ.get("OSINT_CACHE_TTL_SECONDS", "86400")),
            shodan_url=os.environ.get("SHODAN_URL") or DEFAULT_SHODAN_URL,
            otx_url=os.environ.get("OTX_URL") or DEFAULT_OTX_URL,
            abuseipdb_url=os.environ.get("ABUSEIPDB_URL") or DEFAULT_ABUSEIPDB_URL,
            ipqualityscore_url=os.environ.get("IPQUALITYSCORE_URL") or DEFAULT_IPQUALITYSCORE_URL,
            shodan_api_key=os.environ.get("SHODAN_API_KEY") or None,
            otx_api_key=os.environ.get("OTX_API_KEY") or None,
            abuseipdb_api_key=os.environ.get("ABUSEIPDB_API_KEY") or None,
            ipqualityscore_api_key=os.environ.get("IPQUALITYSCORE_API_KEY") or None,
        )
