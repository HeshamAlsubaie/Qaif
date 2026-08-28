"""QAIF Layer 6 unit 6.2 — the read-only case API (``modules.api``).

An ASGI (FastAPI) app that exposes an assembled forensic case for reading and can write EXACTLY ONE
thing: a human's review decision on an AI suggestion (R6). Reads reuse the report module's
SELECT-only ``CaseReader`` and the Layer-4 timeline read-only, and preserve R4 tier separation into
every response; the single write records who/when (R10) and touches only the suggestion status +
one audit row.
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
from .inventory import RouteInfo, assert_single_write_route, route_inventory, state_changing_routes
from .service import ReviewOutcome

__all__ = [
    "ApiConfig",
    "AttributionCorrelationSource",
    "CorrelationSource",
    "CorrelationView",
    "NullCorrelationSource",
    "ReviewOutcome",
    "RouteInfo",
    "assert_single_write_route",
    "create_app",
    "route_inventory",
    "state_changing_routes",
]
