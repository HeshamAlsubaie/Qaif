"""The whole-API contract: EXACTLY ONE state-changing route, and it is the R6 review endpoint."""

from __future__ import annotations

import pytest

from modules.api import (
    ApiConfig,
    assert_single_write_route,
    create_app,
    route_inventory,
    state_changing_routes,
)
from modules.api.inventory import RouteInfo


def _app():
    return create_app(config=ApiConfig())


def test_exactly_one_state_changing_route() -> None:
    app = _app()
    writes = state_changing_routes(app)
    assert len(writes) == 1
    (write,) = writes
    assert write.path == "/cases/{case_id}/suggestions/{suggestion_id}/review"
    assert write.methods == ("POST",)


def test_every_other_route_is_a_read() -> None:
    app = _app()
    reads = [r for r in route_inventory(app) if not r.state_changing]
    assert reads, "there are read routes"
    # Reads are GET, EXCEPT the outbound IOC lookup: a POST that mutates no QAIF state and so is
    # explicitly classified read-only-query, not a write.
    for r in reads:
        if r.methods == ("GET",):
            assert r.read_only_query is False
        else:
            assert r.path == "/lookup"
            assert r.methods == ("POST",)
            assert r.read_only_query is True
    # The documented reads (health + 8 case resources + cross-case /search) are all present.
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
    ):
        assert expected in paths


def test_assert_single_write_route_returns_the_write() -> None:
    write = assert_single_write_route(_app())
    assert isinstance(write, RouteInfo)
    assert write.state_changing is True


def test_assert_fails_when_a_second_write_route_is_added() -> None:
    app = _app()

    @app.post("/cases/{case_id}/tamper")
    def _tamper() -> dict[str, str]:  # pragma: no cover - never called
        return {}

    with pytest.raises(AssertionError):
        assert_single_write_route(app)
