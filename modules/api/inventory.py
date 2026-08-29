"""Route inventory — the machine-checkable proof that the API has EXACTLY the intended write routes.

The whole platform value rests on the API being read-only except a SMALL, KNOWN, audited set of
writes. This module walks the mounted routes and classifies each by whether it **mutates QAIF
state** — a write to a case, custody, or the database — NOT by HTTP verb. That distinction matters:
a POST is not automatically a write. The IOC-lookup endpoint (``POST /lookup``) only queries
third-party intelligence sources and writes NOTHING to QAIF, so despite its verb it is a read/query
route, not a state change.

Classification is verb-gated but marker-overridable, and the SAFE DEFAULT is "write": a route is a
write iff it uses a state-changing verb (POST/PUT/PATCH/DELETE) AND it has NOT explicitly declared
itself a read-only query (via :data:`READ_ONLY_QUERY_EXTRA` in its ``openapi_extra``). So a POST
added without thought counts as a write and trips the guard; only a conscious, auditable opt-out
reclassifies it. GET/HEAD/OPTIONS are always reads.

There are exactly FOUR intentional, audited write routes (:data:`INTENTIONAL_WRITE_PATHS`):

* ``POST /cases/{case_id}/suggestions/{suggestion_id}/review`` — the R6 human review decision;
* ``POST /cases/promote`` — promote-to-case: create/augment a case + custody-sealed intel snapshot;
* ``POST /cases`` — open-case: create an EMPTY, attributed case container with its genesis custody
  event (who/when/why). This is the case-GENESIS write — the deliberate boundary where
  investigation-under-custody begins; a DIFFERENT forensic act from promote (which seals evidence);
* ``POST /cases/{case_id}/evidence`` — add-to-case: inside an EXISTING case, seal ONE finding as
  intel-snapshot evidence under the case's chain (one ACQUIRED custody event per add). This is the
  in-case evidence-COLLECTION write ("adding = collecting"), distinct from promote (out-of-case →
  new/seeded case). It shares the SAME path as the GET evidence manifest — GET lists, POST adds.

All four are deliberate and audited (R10). The count grew 2→3 (open-case) then 3→4 (add-to-case)
CONSCIOUSLY; a FIFTH, unplanned write route (or a missing one) still fails loudly.
:func:`assert_write_routes` runs at construction time, so such a regression surfaces at startup, not
silently in production; the tests assert the same invariant against the built app.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass
from typing import Any

from starlette.applications import Starlette
from starlette.routing import Route

# The HTTP verbs that CAN mutate state. HEAD/OPTIONS are auto-added by the framework and never
# state-changing; GET is a read. A verb match is necessary but not sufficient — see below.
_STATE_CHANGING_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})

# The opt-out marker a route sets in its FastAPI ``openapi_extra`` to declare that, despite using a
# state-changing verb, it mutates NO QAIF state (it only reads/queries — e.g. an outbound intel
# lookup that writes to no case, custody, or DB). Setting this to ``True`` reclassifies the route as
# a read/query, so it does not count toward the single-write-route budget. It is a deliberate,
# auditable opt-out: the default for any write verb is "write". The ``x-`` prefix keeps it a valid,
# clearly-custom OpenAPI extension key, so the intent is also visible in the published schema.
READ_ONLY_QUERY_EXTRA = "x-qaif-read-only-query"

# The framework's own auto-mounted GET routes (docs/schema). They are reads; excluded so the
# inventory reflects the API's OWN surface.
_FRAMEWORK_PATHS = frozenset({"/openapi.json", "/docs", "/docs/oauth2-redirect", "/redoc"})

# THE intentional, audited write routes — the complete allowlist. Every other state-changing route
# is unplanned and must trip :func:`assert_write_routes`. Both writes record an R10 audit row.
REVIEW_WRITE_PATH = "/cases/{case_id}/suggestions/{suggestion_id}/review"
PROMOTE_WRITE_PATH = "/cases/promote"
OPEN_CASE_WRITE_PATH = "/cases"  # case-genesis: create an empty, attributed case container
# in-case evidence collection (POST); the GET on the same path reads the manifest
ADD_TO_CASE_WRITE_PATH = "/cases/{case_id}/evidence"
INTENTIONAL_WRITE_PATHS = frozenset(
    {REVIEW_WRITE_PATH, PROMOTE_WRITE_PATH, OPEN_CASE_WRITE_PATH, ADD_TO_CASE_WRITE_PATH}
)


@dataclass(frozen=True)
class RouteInfo:
    """One mounted route: its path, its HTTP methods, and whether it mutates QAIF state.

    ``state_changing`` is the authoritative verdict (verb-gated, marker-overridable).
    ``read_only_query`` records WHY a write-verb route is nonetheless a read: it carried the
    :data:`READ_ONLY_QUERY_EXTRA` opt-out (the ``POST /lookup`` intel endpoint). For a pure read
    (GET) it is simply ``False`` — there was no verb to override.
    """

    path: str
    methods: tuple[str, ...]
    state_changing: bool
    read_only_query: bool = False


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


def _is_read_only_query(route: Route) -> bool:
    """True iff *route* declared the :data:`READ_ONLY_QUERY_EXTRA` opt-out.

    FastAPI's ``APIRoute`` (a ``Route`` subclass) exposes the endpoint's ``openapi_extra`` dict;
    a plain Starlette route has no such attribute, in which case the route has made no opt-out and
    this is ``False`` (the safe default: it stays classified by its verb).
    """
    extra = getattr(route, "openapi_extra", None) or {}
    return bool(extra.get(READ_ONLY_QUERY_EXTRA))


def route_inventory(app: Starlette) -> tuple[RouteInfo, ...]:
    """Return every mounted HTTP route with its methods and a state-mutation verdict.

    A route mutates QAIF state iff it uses a state-changing verb AND has not opted out as a
    read-only query. Framework docs/schema routes are excluded — the inventory is the API's own
    surface.
    """
    infos: list[RouteInfo] = []
    for route in _walk(app.routes):
        if route.methods is None or route.path in _FRAMEWORK_PATHS:
            continue
        methods = tuple(sorted(route.methods))
        uses_write_verb = bool(_STATE_CHANGING_METHODS & set(methods))
        read_only_query = uses_write_verb and _is_read_only_query(route)
        infos.append(
            RouteInfo(
                path=route.path,
                methods=methods,
                state_changing=uses_write_verb and not read_only_query,
                read_only_query=read_only_query,
            )
        )
    return tuple(infos)


def state_changing_routes(app: Starlette) -> tuple[RouteInfo, ...]:
    """Return only the state-changing routes (should be exactly the intentional writes)."""
    return tuple(r for r in route_inventory(app) if r.state_changing)


def assert_write_routes(app: Starlette) -> tuple[RouteInfo, ...]:
    """Assert the state-changing routes are EXACTLY the intentional writes; raise otherwise.

    The mutating routes must be precisely :data:`INTENTIONAL_WRITE_PATHS` — the R6 review,
    promote-to-case, open-case, AND add-to-case, all deliberate and audited. A FIFTH, unplanned
    write route (or a missing one) raises. Runs at construction so the read-only-except-known-writes
    contract is enforced before the app ever serves a request.
    """
    writes = state_changing_routes(app)
    paths = frozenset(r.path for r in writes)
    if paths != INTENTIONAL_WRITE_PATHS or len(writes) != len(INTENTIONAL_WRITE_PATHS):
        raise AssertionError(
            "the API must expose EXACTLY the intentional, audited write routes "
            f"{sorted(INTENTIONAL_WRITE_PATHS)} (the R6 suggestion review, promote-to-case, "
            f"open-case, AND add-to-case); found {len(writes)}: "
            f"{sorted((r.path, r.methods) for r in writes)}"
        )
    return writes
