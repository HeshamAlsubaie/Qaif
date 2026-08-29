"""Configuration for the Triage sandbox connector: hosts, key, caps — and the safety pivot.

The single most important field here is ``private_base_url``. On the PUBLIC Triage cloud a
submission is visible to every Triage account — there is no private flag on the public submit
endpoint (the spec's ``privacy_note``). QAIF therefore refuses to submit case-derived evidence
on the public cloud by default. Configuring ``private_base_url`` (env ``TRIAGE_PRIVATE_BASE_URL``,
the private-cloud host) is what makes a submission private — and its mere PRESENCE flips the
connector to *private-by-default* with no code change, exactly as required. Until it is set, the
connector is public-only and submission is refused by default.

The API key comes ONLY from the environment (``TRIAGE_API_KEY`` — R7); it never appears in
source. Base URLs are the documented public defaults (:file:`triage_endpoints.json`), overridable
so a private/Recorded-Future host can be swapped in without a code change.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

# The documented public host (triage_endpoints.json meta.base_url). Reads (search, status,
# report) default here. NOT a secret — a public API base URL.
DEFAULT_PUBLIC_BASE_URL = "https://tria.ge/api/v0"


@dataclass(frozen=True)
class TriageConfig:
    """Runtime configuration for :class:`~modules.ingestion.sandbox.triage.TriageClient`.

    * ``base_url`` — the read host (search/status/report). Public cloud by default.
    * ``private_base_url`` — the PRIVATE-cloud submit host. ``None`` => public-only, submission
      refused by default (R9). Setting it (``TRIAGE_PRIVATE_BASE_URL``) flips submission to
      private-by-default with no code change — the whole safety design turns on this field.
    * ``api_key`` — Bearer token, env-only (R7). ``None`` => reads that need auth fail loudly.
    * ``default_confidence`` — every emitted item is probabilistic (R4); the sandbox reports no
      numeric confidence QAIF can trust as ground truth, so a conservative default is assigned.
    * ``timeout_seconds`` / ``max_retries`` — HTTP timeout and 429 back-off retries.
    * ``poll_interval_seconds`` / ``poll_timeout_seconds`` — await-report cadence and ceiling.
    * ``cache_dir`` / ``cache_ttl_seconds`` — a re-run of a read must not re-query; ``None``
      selects a per-user default directory.
    """

    base_url: str = DEFAULT_PUBLIC_BASE_URL
    private_base_url: str | None = None
    api_key: str | None = None
    default_confidence: float = 0.5
    timeout_seconds: float = 30.0
    max_retries: int = 3
    poll_interval_seconds: float = 5.0
    poll_timeout_seconds: float = 1800.0
    cache_dir: Path | None = None
    cache_ttl_seconds: int = 86_400

    def __post_init__(self) -> None:
        """Reject an incoherent configuration loudly at construction."""
        if not 0.0 <= self.default_confidence <= 1.0:
            raise ValueError(
                f"default_confidence must be within [0, 1]; got {self.default_confidence}"
            )
        if self.poll_interval_seconds <= 0:
            raise ValueError("poll_interval_seconds must be > 0")
        if self.poll_timeout_seconds <= 0:
            raise ValueError("poll_timeout_seconds must be > 0")

    @property
    def private_configured(self) -> bool:
        """True iff a private-cloud submit host is configured — the private-by-default pivot."""
        return bool(self.private_base_url)

    @property
    def submit_base_url(self) -> str:
        """Where a submission is POSTed: the private host when configured, else the public host.

        When this returns the public host, :meth:`private_configured` is ``False`` and the submit
        consent rules refuse case-derived/sensitive samples by default (R9).
        """
        return self.private_base_url or self.base_url

    @classmethod
    def from_env(cls) -> TriageConfig:
        """Build config from the environment (key and hosts; values never hardcoded, R7)."""
        cache = os.environ.get("TRIAGE_CACHE_DIR")
        return cls(
            base_url=os.environ.get("TRIAGE_BASE_URL") or DEFAULT_PUBLIC_BASE_URL,
            private_base_url=os.environ.get("TRIAGE_PRIVATE_BASE_URL") or None,
            api_key=os.environ.get("TRIAGE_API_KEY") or None,
            default_confidence=float(os.environ.get("TRIAGE_DEFAULT_CONFIDENCE", "0.5")),
            timeout_seconds=float(os.environ.get("TRIAGE_TIMEOUT", "30")),
            max_retries=int(os.environ.get("TRIAGE_MAX_RETRIES", "3")),
            poll_interval_seconds=float(os.environ.get("TRIAGE_POLL_INTERVAL", "5")),
            poll_timeout_seconds=float(os.environ.get("TRIAGE_POLL_TIMEOUT", "1800")),
            cache_dir=Path(cache) if cache else None,
            cache_ttl_seconds=int(os.environ.get("TRIAGE_CACHE_TTL_SECONDS", "86400")),
        )
