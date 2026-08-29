"""Tests for the PUBLIC sandbox free-analysis path — POST /sandbox/submit + GET /sandbox/report.

This is the landing "drop a file for analysis" backend: an arbitrary file forwarded to Triage for
intel, OUTSIDE any case, with NO custody and NOT as evidence. What is proven here:

* submit forwards the file to the client's PUBLIC-opt-in gate (``allow_public_exposure=True``,
  ``sensitive=False``) and returns ``{sample_id, status}``;
* the ingest/case R9 refusal is UNCHANGED — the client's default (sensitive) submit still refuses,
  so the public path did not weaken the safe default;
* the report poll returns ``{status, report: null}`` while running, the full report once reported;
* the sandbox routes are NOT counted as case writes (guard stays EXACTLY four);
* an unreachable/unconfigured/refused sandbox degrades to a clean status, never a 500.

The Triage HTTP is fully mocked — no live sandbox is ever contacted.
"""

from __future__ import annotations

from typing import Any

import pytest
from starlette.testclient import TestClient

from modules.api import create_app
from modules.api.config import ApiConfig
from modules.api.inventory import assert_write_routes, state_changing_routes
from modules.ingestion.sandbox import (
    PublicExposureRefused,
    SampleNotFoundError,
    TriageClient,
    TriageConfig,
    TriageError,
)


class _StubClient:
    """A TriageClient stand-in that records the submit kwargs and returns canned poll/report data.

    Structurally matches the surface the routes use (``submit`` / ``poll`` / ``report``). It lets a
    test assert the route forwarded ``allow_public_exposure=True`` + ``sensitive=False`` and drives
    the degrade paths by raising on demand.
    """

    def __init__(
        self,
        *,
        sample_id: str = "sample-xyz",
        submit_error: Exception | None = None,
        status: str = "running",
        report_body: dict[str, Any] | None = None,
        poll_error: Exception | None = None,
        report_error: Exception | None = None,
    ) -> None:
        self._sample_id = sample_id
        self._submit_error = submit_error
        self._status = status
        self._report_body = report_body
        self._poll_error = poll_error
        self._report_error = report_error
        self.submit_calls: list[dict[str, Any]] = []
        self.poll_calls: list[str] = []
        self.report_calls: list[str] = []

    def submit(
        self,
        sample: bytes,
        *,
        filename: str,
        allow_public_exposure: bool = False,
        sensitive: bool = True,
        kind: str = "file",
    ) -> str:
        self.submit_calls.append(
            {
                "sample": sample,
                "filename": filename,
                "allow_public_exposure": allow_public_exposure,
                "sensitive": sensitive,
                "kind": kind,
            }
        )
        if self._submit_error is not None:
            raise self._submit_error
        return self._sample_id

    def poll(self, sample_id: str) -> str:
        self.poll_calls.append(sample_id)
        if self._poll_error is not None:
            raise self._poll_error
        return self._status

    def report(self, sample_id: str) -> dict[str, Any]:
        self.report_calls.append(sample_id)
        if self._report_error is not None:
            raise self._report_error
        return self._report_body or {}


def _client(stub: _StubClient) -> TestClient:
    # The stub is structurally a TriageClient (duck-typed); cast for the type checker.
    app = create_app(config=ApiConfig(), sandbox_client=stub)  # type: ignore[arg-type]
    return TestClient(app, raise_server_exceptions=False)


# -- POST /sandbox/submit ----------------------------------------------------


def test_submit_forwards_public_optin_and_returns_sample_id() -> None:
    stub = _StubClient(sample_id="sample-xyz")
    resp = _client(stub).post(
        "/sandbox/submit",
        files={"file": ("mal.bin", b"MZDATA", "application/octet-stream")},
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["sample_id"] == "sample-xyz"
    assert body["status"] == "pending"
    # The landing path opted into PUBLIC analysis on a NON-sensitive file, via the client's gate.
    assert len(stub.submit_calls) == 1
    call = stub.submit_calls[0]
    assert call["allow_public_exposure"] is True
    assert call["sensitive"] is False
    assert call["sample"] == b"MZDATA"
    assert call["filename"] == "mal.bin"


def test_submit_refusal_is_surfaced_not_forced() -> None:
    """If the client's consent gate refuses, the route surfaces a clean 403 — never forces it."""
    stub = _StubClient(submit_error=PublicExposureRefused("refused to expose sensitive sample"))
    resp = _client(stub).post("/sandbox/submit", files={"file": ("x.bin", b"x")})
    assert resp.status_code == 403
    assert "refus" in resp.json()["detail"].lower()


def test_submit_unreachable_is_clean_not_500() -> None:
    """Triage unreachable/unconfigured → a clean 502, never a 500 crash."""
    stub = _StubClient(submit_error=TriageError("Triage transport failure: connection refused"))
    resp = _client(stub).post("/sandbox/submit", files={"file": ("x.bin", b"x")})
    assert resp.status_code == 502
    assert resp.status_code != 500
    assert resp.json()["detail"]


# -- GET /sandbox/report/{sample_id} -----------------------------------------


def test_report_running_returns_null_report() -> None:
    stub = _StubClient(status="running")
    resp = _client(stub).get("/sandbox/report/sample-xyz")
    assert resp.status_code == 200
    body = resp.json()
    assert body["sample_id"] == "sample-xyz"
    assert body["status"] == "running"
    assert body["report"] is None
    assert stub.report_calls == []  # not fetched while running


def test_report_reported_returns_full_report() -> None:
    overview = {
        "sample": {"id": "sample-xyz"},
        "score": 10,
        "signatures": [{"name": "ransomware"}],
    }
    stub = _StubClient(status="reported", report_body=overview)
    resp = _client(stub).get("/sandbox/report/sample-xyz")
    assert resp.status_code == 200
    body = resp.json()
    assert body["status"] == "reported"
    assert body["report"]["score"] == 10
    assert body["report"]["signatures"][0]["name"] == "ransomware"
    assert stub.report_calls == ["sample-xyz"]


def test_report_unknown_sample_is_404() -> None:
    stub = _StubClient(poll_error=SampleNotFoundError("no such sample"))
    resp = _client(stub).get("/sandbox/report/nope")
    assert resp.status_code == 404


def test_report_unreachable_is_clean_not_500() -> None:
    stub = _StubClient(poll_error=TriageError("Triage Indexer unreachable"))
    resp = _client(stub).get("/sandbox/report/sample-xyz")
    assert resp.status_code == 502
    assert resp.status_code != 500


# -- the ingest/case R9 refusal is UNCHANGED ---------------------------------


class _NoPostTransport:
    """A transport that records posts (none must occur on a refusal); never touches a network."""

    def __init__(self) -> None:
        self.post_urls: list[str] = []

    def get_json(self, url: str, *, context: str) -> object:
        return {}

    def post_multipart(
        self, url: str, fields: dict[str, str], file: tuple[str, bytes] | None, *, context: str
    ) -> object:
        self.post_urls.append(url)
        return {"id": "should-not-happen"}


class _SpyAudit:
    def __init__(self) -> None:
        self.records: list[dict[str, Any]] = []

    def record(
        self,
        *,
        actor: str,
        action: str,
        target: str,
        case_id: int | None = None,
        details: str | None = None,
    ) -> None:
        self.records.append({"action": action, "target": target, "details": details})


def test_ingest_default_r9_refusal_is_unchanged() -> None:
    """The public route weakened nothing: the client's DEFAULT (sensitive) submit still refuses, and
    an explicit ``allow_public_exposure=False`` also refuses — the safe default held."""
    transport = _NoPostTransport()
    audit = _SpyAudit()
    client = TriageClient(
        TriageConfig(base_url="https://tria.ge/api/v0", api_key="k"),
        transport=transport,  # type: ignore[arg-type]
        audit=audit,  # type: ignore[arg-type]
    )
    # Default (case-derived / sensitive) submit is refused on the public cloud (R9).
    with pytest.raises(PublicExposureRefused):
        client.submit(b"MZ", filename="evil.exe")
    # A non-sensitive sample WITHOUT the explicit opt-in is still refused.
    with pytest.raises(PublicExposureRefused):
        client.submit(b"MZ", filename="pub.exe", allow_public_exposure=False, sensitive=False)
    assert transport.post_urls == [], "a refused submission must POST nothing"
    # Every refused attempt was still audited (R10).
    assert all(r["action"] == "sandbox.submit" for r in audit.records)
    assert len(audit.records) == 2


# -- the sandbox routes are NOT case writes ----------------------------------


def test_sandbox_routes_are_not_writes_guard_stays_four() -> None:
    """POST /sandbox/submit is a marked read/query and GET /sandbox/report is a read — neither
    counts toward the case-write budget, which stays EXACTLY four."""
    app = create_app(config=ApiConfig())
    writes = state_changing_routes(app)
    paths = {r.path for r in writes}
    assert len(writes) == 4
    assert "/sandbox/submit" not in paths
    assert "/sandbox/report/{sample_id}" not in paths
    # The construction-time guard still passes with exactly the four intentional case writes.
    assert len(assert_write_routes(app)) == 4
