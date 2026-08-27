"""Configuration for the malware-classification module: endpoints, keys, rate caps.

This module AGGREGATES what two named threat-intel sources already say about a file
hash — it builds and runs no model. Its configuration is therefore two read
endpoints, their per-source rate ceilings, a shared cache, and the confidence knobs
that turn *source agreement* into a score.

Endpoints are named public defaults (mirroring the crypto/darkweb precedent) and are
overridable from the environment, so a self-hosted mirror can be swapped in without a
code change. API keys come *only* from the environment (R7); their names live in
``.env.example`` with empty values and never appear in source.

Confidences are declared here because every emitted entity/relationship/finding is
probabilistic (R4). They encode the module's single scoring idea — *source agreement*:

* ``agreement_confidence`` — both sources independently assign the *same* family.
* ``single_source_confidence`` — only one source assigns the family (the other is
  silent, unknown, or does not name that family).
* ``disagreement_confidence`` — both sources name families but they do NOT overlap;
  BOTH families are still recorded (never silently pick one), each at this lower score.

Ordering ``agreement >= single_source >= disagreement`` is enforced at construction.
``file_confidence`` scores the looked-up file entity itself: its hash *identity* is
certain, so it defaults to 1.0 — what is probabilistic is the family attribution, not
which file was queried.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

# Public default endpoints (overridable via env). Not secrets — base URLs of public
# reputation APIs.
DEFAULT_MALWAREBAZAAR_URL = "https://mb-api.abuse.ch/api/v1/"
DEFAULT_VIRUSTOTAL_URL = "https://www.virustotal.com/api/v3"

# VirusTotal's public (free) tier allows 4 requests/minute — far tighter than an
# explorer's per-second budget. The VT path floors its rate limiter at this interval so
# the ceiling holds even if a global interval is configured faster (docs/ENVIRONMENT.md).
VIRUSTOTAL_MAX_CALLS_PER_MIN = 4
VIRUSTOTAL_MIN_INTERVAL_SECONDS = 60.0 / VIRUSTOTAL_MAX_CALLS_PER_MIN  # 15.0s

# abuse.ch MalwareBazaar has no strict documented per-second budget; be a polite client.
DEFAULT_MALWAREBAZAAR_MIN_INTERVAL_SECONDS = 1.0


@dataclass(frozen=True)
class ClassifierConfig:
    """Runtime configuration for reputation aggregation across MalwareBazaar and VirusTotal.

    * ``agreement_confidence`` / ``single_source_confidence`` / ``disagreement_confidence``
      — the source-agreement scoring described in the module docstring.
    * ``file_confidence`` — score for the looked-up ``FileHash`` entity (identity is
      certain; defaults to 1.0).
    * ``timeout_seconds`` / ``max_retries`` — HTTP timeout and 429 back-off retries.
    * ``malwarebazaar_min_interval_seconds`` / ``virustotal_min_interval_seconds`` — the
      per-source throttle floors; the VT floor is raised to the 4/min ceiling.
    * ``cache_dir`` / ``cache_ttl_seconds`` — a re-run must not re-query (caching is
      mandatory and VT's budget is tiny); ``None`` selects a per-user default directory.
    * ``*_url`` — swappable endpoints.
    * ``malwarebazaar_api_key`` / ``virustotal_api_key`` — from env only (R7).
    """

    agreement_confidence: float = 0.85
    single_source_confidence: float = 0.5
    disagreement_confidence: float = 0.4
    file_confidence: float = 1.0
    timeout_seconds: float = 30.0
    max_retries: int = 3
    malwarebazaar_min_interval_seconds: float = DEFAULT_MALWAREBAZAAR_MIN_INTERVAL_SECONDS
    virustotal_min_interval_seconds: float = VIRUSTOTAL_MIN_INTERVAL_SECONDS
    cache_dir: Path | None = None
    cache_ttl_seconds: int = 86_400
    malwarebazaar_url: str = DEFAULT_MALWAREBAZAAR_URL
    virustotal_url: str = DEFAULT_VIRUSTOTAL_URL
    malwarebazaar_api_key: str | None = None
    virustotal_api_key: str | None = None

    def __post_init__(self) -> None:
        """Reject an incoherent confidence configuration loudly at construction."""
        for name in (
            "agreement_confidence",
            "single_source_confidence",
            "disagreement_confidence",
            "file_confidence",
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
                "single_source_confidence must be >= disagreement_confidence: two sources "
                "naming different families is weaker than one source naming a family"
            )

    def virustotal_rate_interval(self) -> float:
        """Min seconds between VirusTotal calls: the 4/min ceiling floors the configured value.

        Enforces ``<= 4 calls/minute`` on the VT path even if a faster interval is
        configured, while still honouring a stricter (slower) setting.
        """
        return max(self.virustotal_min_interval_seconds, VIRUSTOTAL_MIN_INTERVAL_SECONDS)

    @classmethod
    def from_env(cls) -> ClassifierConfig:
        """Build config from the environment (keys and endpoints; values never hardcoded, R7)."""
        cache = os.environ.get("CLASSIFIER_CACHE_DIR")
        return cls(
            agreement_confidence=float(os.environ.get("CLASSIFIER_AGREEMENT_CONFIDENCE", "0.85")),
            single_source_confidence=float(
                os.environ.get("CLASSIFIER_SINGLE_SOURCE_CONFIDENCE", "0.5")
            ),
            disagreement_confidence=float(
                os.environ.get("CLASSIFIER_DISAGREEMENT_CONFIDENCE", "0.4")
            ),
            file_confidence=float(os.environ.get("CLASSIFIER_FILE_CONFIDENCE", "1.0")),
            timeout_seconds=float(os.environ.get("CLASSIFIER_TIMEOUT", "30")),
            max_retries=int(os.environ.get("CLASSIFIER_MAX_RETRIES", "3")),
            malwarebazaar_min_interval_seconds=float(
                os.environ.get("MALWAREBAZAAR_MIN_INTERVAL", "1.0")
            ),
            virustotal_min_interval_seconds=float(
                os.environ.get("VIRUSTOTAL_MIN_INTERVAL", str(VIRUSTOTAL_MIN_INTERVAL_SECONDS))
            ),
            cache_dir=Path(cache) if cache else None,
            cache_ttl_seconds=int(os.environ.get("CLASSIFIER_CACHE_TTL_SECONDS", "86400")),
            malwarebazaar_url=os.environ.get("MALWAREBAZAAR_URL") or DEFAULT_MALWAREBAZAAR_URL,
            virustotal_url=os.environ.get("VIRUSTOTAL_URL") or DEFAULT_VIRUSTOTAL_URL,
            malwarebazaar_api_key=os.environ.get("MALWAREBAZAAR_API_KEY") or None,
            virustotal_api_key=os.environ.get("VIRUSTOTAL_API_KEY") or None,
        )
