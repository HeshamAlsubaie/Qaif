"""The ``POST /lookup`` contract: multi-source intel, clean unrecognized handling, and — the
whole point — it does NOT count as a write, so the API still has EXACTLY ONE state-changing route.

``/lookup`` is case-independent and reads NOTHING from QAIF: no case, no custody, no DB session is
even wired here. So these tests inject a fake dispatcher (the real engine's outbound I/O is proven
in ``modules/lookup``), assert the response shape, and — critically — assert the single-write-route
guard still passes with ``/lookup`` mounted.
"""

from __future__ import annotations

from starlette.testclient import TestClient

from modules.api import (
    ApiConfig,
    assert_write_routes,
    create_app,
    route_inventory,
    state_changing_routes,
)
from modules.api.inventory import INTENTIONAL_WRITE_PATHS
from modules.lookup.detect import IndicatorType
from modules.lookup.result import (
    EXTERNAL_CLAIM_TIER,
    STATUS_NOT_CONFIGURED,
    STATUS_NOT_FOUND,
    STATUS_OK,
    LookupResult,
    SourceResult,
)

_REVIEW_PATH = "/cases/{case_id}/suggestions/{suggestion_id}/review"


class _FakeDispatcher:
    """Stands in for :class:`IocLookupDispatcher`. Records the ONE method a route may call.

    It exposes ONLY ``lookup`` — there is deliberately no ``submit``/``upload`` path to call, so a
    route reaching for sample submission (R9) would fail loudly rather than silently detonate.
    """

    def __init__(self, result: LookupResult) -> None:
        self._result = result
        self.calls: list[tuple[str, IndicatorType | None]] = []

    def lookup(self, indicator: str, *, type_override: IndicatorType | None = None) -> LookupResult:
        self.calls.append((indicator, type_override))
        return self._result


def _client(result: LookupResult) -> tuple[TestClient, _FakeDispatcher]:
    dispatcher = _FakeDispatcher(result)
    app = create_app(config=ApiConfig(), lookup_dispatcher=dispatcher)  # type: ignore[arg-type]
    return TestClient(app, raise_server_exceptions=False), dispatcher


def _multi_source_result() -> LookupResult:
    return LookupResult(
        indicator="8.8.8.8",
        detected_type=IndicatorType.IP.value,
        detail="ipv4",
        recognized=True,
        results=(
            SourceResult(
                source="shodan",
                family="osint",
                queried_value="8.8.8.8",
                status=STATUS_OK,
                timestamp="2026-08-29T00:00:00+00:00",
                payload={"open_ports": [53, 443]},
            ),
            SourceResult(
                source="abuseipdb",
                family="osint",
                queried_value="8.8.8.8",
                status=STATUS_NOT_FOUND,
                timestamp="2026-08-29T00:00:00+00:00",
                payload=None,
            ),
        ),
        note=None,
        elapsed_ms=12.5,
    )


def test_lookup_returns_multi_source_results() -> None:
    client, dispatcher = _client(_multi_source_result())

    resp = client.post("/lookup", json={"indicator": "8.8.8.8"})

    assert resp.status_code == 200
    body = resp.json()
    assert body["recognized"] is True
    assert body["detected_type"] == "ip"
    assert len(body["results"]) == 2
    # Every per-source result is an external-source CLAIM, never confirmed QAIF evidence (R4).
    assert {r["source"] for r in body["results"]} == {"shodan", "abuseipdb"}
    for r in body["results"]:
        assert r["tier"] == EXTERNAL_CLAIM_TIER
        assert r["confirmed"] is False
    # The dispatcher was consulted read-only (its only method), with no type override.
    assert dispatcher.calls == [("8.8.8.8", None)]


def test_lookup_forwards_type_override() -> None:
    client, dispatcher = _client(_multi_source_result())

    resp = client.post("/lookup", json={"indicator": "8.8.8.8", "type_override": "ip"})

    assert resp.status_code == 200
    assert dispatcher.calls == [("8.8.8.8", IndicatorType.IP)]


def test_lookup_rejects_unknown_type_override() -> None:
    client, dispatcher = _client(_multi_source_result())

    resp = client.post("/lookup", json={"indicator": "8.8.8.8", "type_override": "not-a-type"})

    # A closed enum ⇒ a malformed override is a clean 422, never a 500 — and never dispatched.
    assert resp.status_code == 422
    assert dispatcher.calls == []


def test_unrecognized_indicator_is_a_clean_response_not_a_500() -> None:
    result = LookupResult(
        indicator="not an indicator",
        detected_type=IndicatorType.UNKNOWN.value,
        detail="unrecognized",
        recognized=False,
        note="unrecognized indicator: its type could not be determined.",
    )
    client, _ = _client(result)

    resp = client.post("/lookup", json={"indicator": "not an indicator"})

    assert resp.status_code == 200
    body = resp.json()
    assert body["recognized"] is False
    assert body["results"] == []
    assert body["note"]


def _cve_result() -> LookupResult:
    """A CVE lookup: NVD (authoritative, ok), OTX (context, not_found), MISP (dormant)."""
    ts = "2026-08-29T00:00:00+00:00"
    return LookupResult(
        indicator="CVE-2021-44228",
        detected_type=IndicatorType.CVE.value,
        detail="cve",
        recognized=True,
        results=(
            SourceResult(
                source="NVD",
                family="vulnerability",
                queried_value="CVE-2021-44228",
                status=STATUS_OK,
                timestamp=ts,
                payload={"present": True, "metadata": {"cvss": {"base_score": 10.0}}},
            ),
            SourceResult(
                source="OTX",
                family="osint",
                queried_value="CVE-2021-44228",
                status=STATUS_NOT_FOUND,
                timestamp=ts,
                payload=None,
            ),
            SourceResult(
                source="MISP",
                family="cti",
                queried_value="CVE-2021-44228",
                status=STATUS_NOT_CONFIGURED,
                timestamp=ts,
                payload={"configured": False, "status": "not_configured"},
            ),
        ),
        elapsed_ms=20.0,
    )


def test_cve_flows_through_lookup_as_external_claims_and_keeps_single_write_route() -> None:
    """A CVE is just another artifact through the EXISTING POST /lookup — adding no write route."""
    client, dispatcher = _client(_cve_result())

    resp = client.post("/lookup", json={"indicator": "CVE-2021-44228"})

    assert resp.status_code == 200
    body = resp.json()
    assert body["detected_type"] == "cve"
    by_source = {r["source"]: r for r in body["results"]}
    assert by_source["NVD"]["status"] == STATUS_OK
    assert by_source["MISP"]["status"] == STATUS_NOT_CONFIGURED
    # Even NVD, the authoritative backbone, is an external-source CLAIM — never confirmed evidence.
    for r in body["results"]:
        assert r["tier"] == EXTERNAL_CLAIM_TIER
        assert r["confirmed"] is False
    assert dispatcher.calls == [("CVE-2021-44228", None)]

    # THE guard still holds with a CVE flowing through /lookup: exactly the two intentional writes.
    writes = assert_write_routes(client.app)
    assert {r.path for r in writes} == INTENTIONAL_WRITE_PATHS


def test_lookup_does_not_add_a_write_route() -> None:
    """THE guard: /lookup is read-only-query; the writes stay EXACTLY the four intentional ones."""
    app = create_app(config=ApiConfig())

    # The construction-time guard passes and returns the four intentional writes.
    writes = assert_write_routes(app)
    assert (
        {r.path for r in writes}
        == INTENTIONAL_WRITE_PATHS
        == {_REVIEW_PATH, "/cases/promote", "/cases", "/cases/{case_id}/evidence"}
    )

    assert {r.path for r in state_changing_routes(app)} == INTENTIONAL_WRITE_PATHS

    # /lookup is present, is a POST, but is classified read-only-query — not a write.
    inventory = {r.path: r for r in route_inventory(app)}
    assert "/lookup" in inventory
    lookup = inventory["/lookup"]
    assert lookup.methods == ("POST",)
    assert lookup.state_changing is False
    assert lookup.read_only_query is True
