"""The whole-API contract: EXACTLY the four intentional, audited write routes.

The write set grew 2→3 (Part 3b: open-case, ``POST /cases``) then 3→4 (Part 3c: add-to-case,
``POST /cases/{case_id}/evidence``) — each a CONSCIOUS, documented step. Add-to-case is the in-case
evidence-collection write ("adding = collecting"), distinct from promote (out-of-case). A
hypothetical FIFTH write route still trips the guard.
"""

from __future__ import annotations

import pytest

from modules.api import (
    ApiConfig,
    assert_write_routes,
    create_app,
    route_inventory,
    state_changing_routes,
)
from modules.api.inventory import INTENTIONAL_WRITE_PATHS

_REVIEW = "/cases/{case_id}/suggestions/{suggestion_id}/review"
_PROMOTE = "/cases/promote"
_OPEN_CASE = "/cases"
_ADD_TO_CASE = "/cases/{case_id}/evidence"


def _app():
    return create_app(config=ApiConfig())


def test_exactly_the_four_state_changing_routes() -> None:
    app = _app()
    writes = state_changing_routes(app)
    assert (
        {r.path for r in writes}
        == {_REVIEW, _PROMOTE, _OPEN_CASE, _ADD_TO_CASE}
        == INTENTIONAL_WRITE_PATHS
    )
    assert all(r.methods == ("POST",) for r in writes)
    assert len(writes) == 4


def test_every_other_route_is_a_read() -> None:
    app = _app()
    reads = [r for r in route_inventory(app) if not r.state_changing]
    assert reads, "there are read routes"
    # Reads are GET, EXCEPT two outbound POSTs that mutate no QAIF state and are so explicitly
    # classified read-only-query, not writes: the IOC lookup (/lookup) and the PUBLIC sandbox
    # file-submit (/sandbox/submit). Both reach an EXTERNAL service, writing no case/custody/DB row.
    read_only_query_posts = {"/lookup", "/sandbox/submit"}
    for r in reads:
        if r.methods == ("GET",):
            assert r.read_only_query is False
        else:
            assert r.path in read_only_query_posts
            assert r.methods == ("POST",)
            assert r.read_only_query is True
    # The documented reads (health + 8 case resources + cross-case /search + /match) are present.
    paths = {r.path for r in reads}
    for expected in (
        "/healthz",
        "/cases/{case_id}",
        "/cases/{case_id}/graph",
        "/cases/{case_id}/timeline",
        "/cases/{case_id}/evidence",
        "/cases/{case_id}/findings",
        "/cases/{case_id}/correlations",
        "/cases/{case_id}/suggestions",
        "/cases/{case_id}/report",
        "/search",
        "/match",
    ):
        assert expected in paths


def test_assert_write_routes_returns_both_intentional_writes() -> None:
    writes = assert_write_routes(_app())
    assert {r.path for r in writes} == INTENTIONAL_WRITE_PATHS
    assert all(w.state_changing is True for w in writes)


def test_assert_fails_when_a_FIFTH_unplanned_write_route_is_added() -> None:
    """The guard still protects after the conscious 3→4: a FIFTH, unallowlisted write route (beyond
    review + promote + open-case + add-to-case) fails loudly."""
    app = _app()

    @app.post("/cases/{case_id}/tamper")
    def _tamper() -> dict[str, str]:  # pragma: no cover - never called
        return {}

    with pytest.raises(AssertionError):
        assert_write_routes(app)


def test_assert_fails_when_an_intentional_write_route_goes_missing() -> None:
    """The guard is exact, not a lower bound: dropping a known write also fails (fewer than two)."""
    from starlette.applications import Starlette

    with pytest.raises(AssertionError):
        assert_write_routes(Starlette())
