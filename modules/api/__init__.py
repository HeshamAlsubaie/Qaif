"""QAIF Layer 6 unit 6.2 — the case API (``modules.api``).

An ASGI (FastAPI) app that exposes an assembled forensic case for reading and can write EXACTLY TWO
things, both deliberate and audited (R10): a human's review decision on an AI suggestion (R6), and a
promote-to-case that opens/augments a case from an IOC lookup under chain of custody. Reads use the
report module's SELECT-only ``CaseReader`` and the Layer-4 timeline read-only, and preserve R4 tier
separation into every response.
"""

from __future__ import annotations

from .app import create_app
from .config import ApiConfig
from .correlations import (
    AttributionCorrelationSource,
    CorrelationSource,
    CorrelationView,
    NullCorrelationSource,
)
from .inventory import RouteInfo, assert_write_routes, route_inventory, state_changing_routes
from .service import PromoteOutcome, ReviewOutcome

__all__ = [
    "ApiConfig",
    "AttributionCorrelationSource",
    "CorrelationSource",
    "CorrelationView",
    "NullCorrelationSource",
    "PromoteOutcome",
    "ReviewOutcome",
    "RouteInfo",
    "assert_write_routes",
    "create_app",
    "route_inventory",
    "state_changing_routes",
]
