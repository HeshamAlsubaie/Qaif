"""Route inventory — the machine-checkable proof that the API has EXACTLY ONE write route.

The whole platform value rests on the API being read-only except the single R6 review endpoint. This
module walks the mounted routes and classifies each by whether it can change state (any of
POST/PUT/PATCH/DELETE). :func:`assert_single_write_route` runs at app-construction time so a future
edit that adds a second write route fails loudly at startup, not silently in production; the tests
assert the same invariant against the built app.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass
from typing import Any

from starlette.applications import Starlette
from starlette.routing import Route

# The HTTP methods that can mutate state. HEAD/OPTIONS are auto-added by the framework and never
# state-changing; GET is a read.
_STATE_CHANGING_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})

# The framework's own auto-mounted GET routes (docs/schema). They are reads; excluded so the
# inventory reflects the API's OWN surface.
_FRAMEWORK_PATHS = frozenset({"/openapi.json", "/docs", "/docs/oauth2-redirect", "/redoc"})


@dataclass(frozen=True)
class RouteInfo:
    """One mounted route: its path, its declared HTTP methods, and whether it can change state."""

    path: str
    methods: tuple[str, ...]
    state_changing: bool


def _walk(routes: Iterable[Any]) -> Iterable[Route]:
    """Yield every concrete :class:`Route`, descending into sub-routers/mounts.

    ``include_router`` in modern FastAPI mounts an ``_IncludedRouter`` that wraps the original
    router (its routes live under ``.original_router.routes``); a ``Mount`` nests under ``.routes``.
    Both are flattened so the inventory sees the leaf endpoints, not the wrappers.
    """
    for route in routes:
        original = getattr(route, "original_router", None)
        if original is not None:
            yield from _walk(original.routes)
        elif isinstance(route, Route):
            yield route
        elif hasattr(route, "routes"):
            yield from _walk(route.routes)


def route_inventory(app: Starlette) -> tuple[RouteInfo, ...]:
    """Return every mounted HTTP route with its methods and a state-changing verdict.

    Framework docs/schema routes are excluded — the inventory is the API's own surface.
    """
    infos: list[RouteInfo] = []
    for route in _walk(app.routes):
        if route.methods is None or route.path in _FRAMEWORK_PATHS:
            continue
        methods = tuple(sorted(route.methods))
        state_changing = bool(_STATE_CHANGING_METHODS & set(methods))
        infos.append(RouteInfo(path=route.path, methods=methods, state_changing=state_changing))
    return tuple(infos)


def state_changing_routes(app: Starlette) -> tuple[RouteInfo, ...]:
    """Return only the routes that can change state (should be exactly one: the review endpoint)."""
    return tuple(r for r in route_inventory(app) if r.state_changing)


def assert_single_write_route(app: Starlette) -> RouteInfo:
    """Assert exactly one state-changing route exists and return it; raise otherwise.

    Runs at construction so the read-only-except-one-write contract is enforced before the app ever
    serves a request.
    """
    writes = state_changing_routes(app)
    if len(writes) != 1:
        raise AssertionError(
            "the API must expose EXACTLY ONE state-changing route (the R6 suggestion review); "
            f"found {len(writes)}: {[(r.path, r.methods) for r in writes]}"
        )
    return writes[0]
