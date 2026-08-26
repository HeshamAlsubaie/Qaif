"""Darkweb ingestion module (Layer 1): passive, feeds-only, probabilistic.

``module_id = "ingestion.darkweb"``, ``output_type = "probabilistic"``. The
highest-legal-sensitivity module: FEEDS ONLY, read-only, victim data never
downloaded or stored, direct onion access refused, network isolated from the
evidence store. Every constraint is enforced in code and proven by tests.
"""

from __future__ import annotations

from .client import DarkwebFeedClient, FeedClient
from .config import DarkwebConfig
from .errors import (
    DarkwebError,
    DirectAccessNotAuthorizedError,
    FeedError,
    NetworkIsolationError,
)
from .module import DarkwebModule, build_module

__all__ = [
    "DarkwebConfig",
    "DarkwebError",
    "DarkwebFeedClient",
    "DarkwebModule",
    "DirectAccessNotAuthorizedError",
    "FeedClient",
    "FeedError",
    "NetworkIsolationError",
    "build_module",
]
