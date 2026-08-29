"""The unified lookup result envelope — every payload is an EXTERNAL-SOURCE CLAIM.

This module carries one honest idea in its shape: the results of an IOC lookup are
*intelligence*, not adjudicated case evidence. A "malicious" verdict from VirusTotal is
"VirusTotal says malicious", never a QAIF fact. So every :class:`SourceResult` is stamped
with :data:`EXTERNAL_CLAIM_TIER` and ``confirmed=False`` — the same tier honesty the rest of
QAIF enforces between probabilistic and confirmed evidence (R4), applied at the lookup layer.
Nothing here writes to a case, a database, or a chain of custody: a lookup is a pure read.

Each source's payload is serialized with the source module's OWN existing serializer
(``report_to_dict`` for reputation, ``observation_to_dict`` for OSINT, ``tx_to_dict`` for a
chain transaction), so the shapes match exactly what those modules already persist and no
new, divergent serialization is invented here.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

# The single tier label every lookup payload carries. This is intelligence — a NAMED external
# source's claim reported verbatim — never confirmed, adjudicated case evidence (R4-style tier
# honesty applied to lookups). It is stamped on every SourceResult and can never be absent.
EXTERNAL_CLAIM_TIER = "external-source-claim"

# Per-source outcome states. "ok" = the source had data; "not_found" = the source was reached
# and had nothing (a finding, not a failure); "error" = the source could not be consulted;
# "not_configured" = the source is intentionally dormant (its URL/credential is unset) — an honest
# "not wired up" state, NOT an error and NEVER fabricated data (mirrors the CTI module's
# graceful-degrade philosophy: an absent OpenCTI/MISP is never fatal). A dormant source lights up
# with zero code change the moment its URL/key is configured.
STATUS_OK = "ok"
STATUS_NOT_FOUND = "not_found"
STATUS_ERROR = "error"
STATUS_NOT_CONFIGURED = "not_configured"


@dataclass(frozen=True)
class SourceResult:
    """One source's answer for one indicator — always an external-source CLAIM.

    ``source`` names which service answered; ``family`` groups it (``reputation`` / ``osint`` /
    ``crypto``). ``queried_value`` is the value actually sent to the source (for a URL this is
    the extracted host, not the full URL). ``status`` is one of the ``STATUS_*`` constants.
    ``payload`` is the source's own serialized answer (``None`` on error / not-found).
    ``error`` carries a REDACTED failure message (R7) when ``status`` is ``error``.
    ``resolved_from`` records provenance when the ``queried_value`` was DERIVED rather than the
    raw indicator — e.g. ``"resolved from URL -> domain"`` when a URL's host was looked up.
    ``elapsed_ms`` is this source's own wall-clock time. ``tier`` and ``confirmed`` are fixed:
    this is a claim, not a QAIF fact, and the fields say so.
    """

    source: str
    family: str
    queried_value: str
    status: str
    timestamp: str
    payload: dict[str, Any] | None = None
    error: str | None = None
    resolved_from: str | None = None
    elapsed_ms: float = 0.0
    tier: str = EXTERNAL_CLAIM_TIER
    confirmed: bool = False

    def to_dict(self) -> dict[str, Any]:
        """Serialize to a JSON-safe dict, carrying the external-claim tier explicitly."""
        return {
            "source": self.source,
            "family": self.family,
            "queried_value": self.queried_value,
            "status": self.status,
            "timestamp": self.timestamp,
            "tier": self.tier,
            "confirmed": self.confirmed,
            "resolved_from": self.resolved_from,
            "elapsed_ms": self.elapsed_ms,
            "payload": self.payload,
            "error": self.error,
        }


@dataclass(frozen=True)
class LookupResult:
    """The overall answer: the indicator, its detected type, and per-source results.

    ``recognized`` is ``False`` for an indicator whose type could not be determined — in that
    case ``results`` is empty and ``note`` explains why (an "unrecognized indicator" answer,
    never a wrong-type guess). ``note`` also records a URL's extracted host when relevant.
    ``elapsed_ms`` is the overall wall-clock time of the (parallel) fan-out.
    """

    indicator: str
    detected_type: str
    detail: str
    recognized: bool
    results: tuple[SourceResult, ...] = ()
    note: str | None = None
    elapsed_ms: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        """Serialize the whole envelope to a JSON-safe dict."""
        return {
            "indicator": self.indicator,
            "detected_type": self.detected_type,
            "detail": self.detail,
            "recognized": self.recognized,
            "note": self.note,
            "elapsed_ms": self.elapsed_ms,
            "results": [r.to_dict() for r in self.results],
        }

    @property
    def sources_with_data(self) -> list[str]:
        """Names of the sources that returned data (``status == ok``)."""
        return [r.source for r in self.results if r.status == STATUS_OK]

    @property
    def errors(self) -> list[str]:
        """The (redacted) error messages of any sources that could not be consulted."""
        return [r.error for r in self.results if r.status == STATUS_ERROR and r.error is not None]
