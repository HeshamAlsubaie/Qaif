"""App composition: session factories built from config URLs, CORS, and inventory over mounts."""

from __future__ import annotations

from fastapi import FastAPI
from starlette.testclient import TestClient

from modules.api import create_app, route_inventory
from modules.api.config import ApiConfig


def test_factories_built_from_config_urls() -> None:
    # engine_from_url builds lazily (no connection), so bogus-but-well-formed URLs are fine here.
    config = ApiConfig(
        read_database_url="postgresql+psycopg://u@h/db",
        write_database_url="postgresql+psycopg://u@h/db",
    )
    app = create_app(config=config)
    assert app.state.read_session_factory is not None
    assert app.state.write_session_factory is not None
    # A NullCorrelationSource is wired by default.
    assert app.state.correlation_source.read(1) == ()


def test_no_urls_leaves_factories_none() -> None:
    app = create_app(config=ApiConfig())
    assert app.state.read_session_factory is None
    assert app.state.write_session_factory is None


def test_healthz_liveness() -> None:
    client = TestClient(create_app(config=ApiConfig()))
    resp = client.get("/healthz")
    assert resp.status_code == 200
    assert resp.json() == {"status": "ok"}


def test_cors_preflight_allows_configured_origin() -> None:
    app = create_app(config=ApiConfig(cors_origins=("http://localhost:5173",)))
    client = TestClient(app)
    resp = client.options(
        "/healthz",
        headers={
            "Origin": "http://localhost:5173",
            "Access-Control-Request-Method": "GET",
        },
    )
    assert resp.headers.get("access-control-allow-origin") == "http://localhost:5173"


def test_inventory_walks_into_mounted_sub_apps() -> None:
    app = create_app(config=ApiConfig())
    sub = FastAPI()

    @sub.get("/ping")
    def _ping() -> dict[str, str]:  # pragma: no cover - never invoked
        return {}

    app.mount("/sub", sub)
    paths = {r.path for r in route_inventory(app)}
    # The mounted GET is discovered (Mount recursion), and it is a read (not state-changing).
    assert any(p.endswith("/ping") for p in paths)
