"""Case-independent IOC lookup dispatcher (``lookup.ioc``).

Takes ANY indicator, auto-detects its type, and fans out — in parallel, read-only — to the
EXISTING QAIF source clients that can answer for that type (the classifier's reputation
sources, the OSINT module's passive sources, and the crypto module's chain explorers),
returning one unified per-source result envelope.

This is not a :class:`~core.contracts.ForensicModule`: it takes no ``Evidence``, joins no case
graph, and writes nothing — no case, no chain of custody, no database. It is a pure lookup.
Every result is stamped as an EXTERNAL-SOURCE CLAIM (``result.EXTERNAL_CLAIM_TIER``), never
confirmed evidence — "VirusTotal says", not "QAIF says" (R4-style tier honesty). Read-only:
only ``lookup`` / ``address_transactions`` / ``transaction`` methods are ever called; no
submit/upload/report/scan path exists here (R9). API keys are redacted from every result (R7).
"""

from __future__ import annotations

from .detect import DetectedIndicator, IndicatorType, detect
from .dispatcher import MODULE_ID, IocLookupDispatcher
from .result import (
    EXTERNAL_CLAIM_TIER,
    STATUS_ERROR,
    STATUS_NOT_CONFIGURED,
    STATUS_NOT_FOUND,
    STATUS_OK,
    LookupResult,
    SourceResult,
)

__all__ = [
    "EXTERNAL_CLAIM_TIER",
    "MODULE_ID",
    "STATUS_ERROR",
    "STATUS_NOT_CONFIGURED",
    "STATUS_NOT_FOUND",
    "STATUS_OK",
    "DetectedIndicator",
    "IndicatorType",
    "IocLookupDispatcher",
    "LookupResult",
    "SourceResult",
    "detect",
]
