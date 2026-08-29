"""Wazuh ingestion source (Layer 1): a READ-ONLY alert feed.

QAIF reads alerts FROM the Wazuh Indexer and NEVER writes back. A Wazuh alert is a SIGNAL that
launches investigation — it is NOT evidence and has NOTHING to do with chain of custody. If an
investigator acts on an alert, they explicitly open a case / add findings via the existing write
routes; this package only READS. It is a read adapter (:class:`WazuhSource`, ``_search`` only) plus
a normalizer (R8 UTC + original-offset timestamps, indicator extraction) behind a small orchestrator
(:class:`WazuhModule`) that degrades gracefully when the source is dormant or unreachable.
"""

from __future__ import annotations

from .config import WazuhConfig
from .errors import (
    WazuhAuthError,
    WazuhError,
    WazuhNotConfiguredError,
    WazuhUnavailableError,
)
from .module import (
    STATUS_DORMANT,
    STATUS_OK,
    STATUS_UNAVAILABLE,
    AlertFeed,
    WazuhModule,
    build_module,
)
from .normalize import extract_indicators, normalize_alert
from .source import HttpWazuhTransport, WazuhSource, WazuhTransport

__all__ = [
    "STATUS_DORMANT",
    "STATUS_OK",
    "STATUS_UNAVAILABLE",
    "AlertFeed",
    "HttpWazuhTransport",
    "WazuhAuthError",
    "WazuhConfig",
    "WazuhError",
    "WazuhModule",
    "WazuhNotConfiguredError",
    "WazuhSource",
    "WazuhTransport",
    "WazuhUnavailableError",
    "build_module",
    "extract_indicators",
    "normalize_alert",
]
