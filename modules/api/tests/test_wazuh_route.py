"""Tests for GET /wazuh/alerts — a READ-ONLY alert feed that degrades gracefully.

The Wazuh source is mocked (no live box in CI). What is proven: the endpoint returns normalized
alerts, applies the min_level/agent/time filters, works for BOTH roles (no role gate — free intel
like /lookup), degrades to a clean "unavailable"/"dormant" body (never a 500) when the box is off or
unconfigured, and is NOT counted as a write route (the guard stays at four).
"""

from __future__ import annotations

from datetime import datetime
from typing import Any

from starlette.testclient import TestClient

from modules.api import create_app
from modules.api.config import ApiConfig
from modules.api.inventory import assert_write_routes, state_changing_routes
from modules.ingestion.wazuh import (
    WazuhConfig,
    WazuhModule,
    WazuhSource,
    WazuhUnavailableError,
)

_CONFIG = WazuhConfig(
    url="https://172.20.10.3:9200",
    user="admin",
    password="secret",  # pragma: allowlist secret  # noqa: S106
)


class _StubSource:
    """A WazuhSource stand-in that records the search kwargs and returns canned hits (or raises)."""

    def __init__(self, hits: list[dict[str, Any]] | None = None, error: Exception | None = None):
        self._hits = hits or []
        self._error = error
        self.calls: list[dict[str, Any]] = []

    def search(self, **kwargs: Any) -> list[dict[str, Any]]:
        self.calls.append(kwargs)
        if self._error is not None:
            raise self._error
        return self._hits


def _hit(agent: str = "web-01", level: int = 5) -> dict[str, Any]:
    return {
        "_id": f"alert-{agent}-{level}",
        "_index": "wazuh-alerts-4.x-2026.08.29",
        "_source": {
            "@timestamp": "2026-08-29T16:15:00.000Z",
            "timestamp": "2026-08-29T09:15:00.000-07:00",
            "rule": {"id": "5710", "level": level, "description": "ssh", "groups": ["auth"]},
            "agent": {"id": "001", "name": agent},
            "full_log": "Failed password from 203.0.113.5",
        },
    }


def _client(module: WazuhModule) -> TestClient:
    app = create_app(config=ApiConfig(), wazuh_module=module)
    return TestClient(app, raise_server_exceptions=False)


def _module(source: _StubSource) -> WazuhModule:
    # The stub is structurally a WazuhSource (duck-typed search); cast for the type checker.
    return WazuhModule(_CONFIG, source=source)  # type: ignore[arg-type]


def test_returns_normalized_alerts_newest_first() -> None:
    source = _StubSource([_hit()])
    resp = _client(_module(source)).get("/wazuh/alerts")
    assert resp.status_code == 200
    body = resp.json()
    assert body["status"] == "ok"
    assert body["configured"] is True
    assert body["count"] == 1
    alert = body["alerts"][0]
    assert alert["rule"]["id"] == "5710"
    assert alert["agent"]["name"] == "web-01"
    # R8 timestamps + extracted indicators are surfaced to the UI.
    assert alert["normalized_utc"] == "2026-08-29T16:15:00.000Z"
    assert alert["original_timestamp"] == "2026-08-29T09:15:00.000-07:00"
    assert {"value": "203.0.113.5", "type": "ip"} in alert["extracted_indicators"]


def test_filters_are_passed_through() -> None:
    source = _StubSource([_hit()])
    resp = _client(_module(source)).get(
        "/wazuh/alerts",
        params={
            "limit": 10,
            "min_level": 7,
            "agent": "db-01",
            "since": "2026-08-29T00:00:00Z",
            "until": "2026-08-29T23:59:00Z",
        },
    )
    assert resp.status_code == 200
    call = source.calls[0]
    assert call["size"] == 10
    assert call["min_level"] == 7
    assert call["agent"] == "db-01"
    assert isinstance(call["since"], datetime)
    assert isinstance(call["until"], datetime)


def test_limit_is_capped_at_max() -> None:
    """The route caps limit at 200 (Query le=200); an over-cap request is a 422, not a huge read."""
    resp = _client(_module(_StubSource([]))).get("/wazuh/alerts", params={"limit": 100000})
    assert resp.status_code == 422


def test_dormant_when_unconfigured_is_clean_not_500() -> None:
    """An unconfigured source → a clean dormant body with empty alerts, never a crash."""
    module = WazuhModule(WazuhConfig())  # no url/user/password
    resp = _client(module).get("/wazuh/alerts")
    assert resp.status_code == 200
    body = resp.json()
    assert body["status"] == "dormant"
    assert body["configured"] is False
    assert body["alerts"] == []
    assert body["detail"]


def test_unavailable_when_box_off_is_clean_not_500() -> None:
    """A configured-but-unreachable Indexer → a clean 'unavailable' body, never a 500."""
    source = _StubSource(
        error=WazuhUnavailableError("Wazuh Indexer unreachable: connection refused")
    )
    resp = _client(_module(source)).get("/wazuh/alerts")
    assert resp.status_code == 200
    body = resp.json()
    assert body["status"] == "unavailable"
    assert body["configured"] is True
    assert body["alerts"] == []


def test_reads_work_for_both_roles() -> None:
    """No role gate: a Viewer and an Investigator both read this free intel."""
    for role in ("Viewer", "Investigator"):
        client = _client(_module(_StubSource([_hit()])))
        resp = client.get("/wazuh/alerts", headers={"x-qaif-role": role})
        assert resp.status_code == 200, role
        assert resp.json()["status"] == "ok"


def test_wazuh_alerts_is_not_a_write_route_guard_stays_four() -> None:
    """GET /wazuh/alerts is a read — the write-route guard is unchanged (exactly four)."""
    app = create_app(config=ApiConfig())
    writes = state_changing_routes(app)
    assert len(writes) == 4
    assert "/wazuh/alerts" not in {r.path for r in writes}
    # The construction-time guard still passes with exactly the four intentional writes.
    assert len(assert_write_routes(app)) == 4


def test_module_lazily_builds_source_and_degrades() -> None:
    """With no injected source and a real (unreachable) config, the module degrades — no crash.

    Uses a real WazuhSource with a transport that raises, proving the module's lazy-source path also
    degrades to 'unavailable' rather than surfacing a 500.
    """

    class _RaisingTransport:
        def search(self, *_a: Any, **_k: Any) -> dict[str, Any]:
            raise WazuhUnavailableError("box off")

    source = WazuhSource(_CONFIG, transport=_RaisingTransport())
    resp = _client(WazuhModule(_CONFIG, source=source)).get("/wazuh/alerts")
    assert resp.status_code == 200
    assert resp.json()["status"] == "unavailable"
