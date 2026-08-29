"""Unit tests for the Triage client: consent gate, audit, read-only, error branching.

Everything is mocked — no network. These prove the safety-critical contract:

* ``submit()`` REFUSES by default and on sensitive samples, only proceeds with an explicit
  ``allow_public_exposure=True`` on a NON-sensitive sample (or when a private endpoint is
  configured), and EVERY attempt (allowed or refused) is audited (R9/R10);
* no method reaches the raw-sample endpoint — the transport refuses binary-artifact URLs;
* the read-only ``TriageSource`` never submits;
* the documented error codes branch distinctly (NOT_FOUND vs REPORT_NOT_AVAILABLE vs 409).
"""

from __future__ import annotations

import io
import urllib.error
from typing import Any

import pytest

from modules.ingestion.sandbox import (
    HttpTriageTransport,
    ProfileNotSettableError,
    PublicExposureRefused,
    ReportNotAvailableError,
    SampleFailedError,
    SampleNotFoundError,
    SubmissionNotAuditableError,
    TriageAuthError,
    TriageClient,
    TriageConfig,
    TriageError,
    TriageRateLimitedError,
    TriageSource,
    map_triage_error,
)

_HASH = "a" * 64


class SpyAudit:
    """Records every audit entry so a test can assert the consent decision was written (R10)."""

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
        self.records.append(
            {
                "actor": actor,
                "action": action,
                "target": target,
                "case_id": case_id,
                "details": details,
            }
        )


class FakeTransport:
    """A stand-in transport that records calls and returns canned JSON — never touches a network."""

    def __init__(
        self,
        *,
        get_result: object = None,
        get_sequence: list[object] | None = None,
        get_error: Exception | None = None,
        post_result: object = None,
    ) -> None:
        self._get_result = get_result
        self._get_sequence = list(get_sequence) if get_sequence is not None else None
        self._get_error = get_error
        self._post_result = post_result if post_result is not None else {"id": "sample-1"}
        self.get_urls: list[str] = []
        self.post_urls: list[str] = []
        self.post_payloads: list[tuple[dict[str, str], tuple[str, bytes] | None]] = []

    def get_json(self, url: str, *, context: str) -> object:
        self.get_urls.append(url)
        if self._get_error is not None:
            raise self._get_error
        if self._get_sequence is not None:
            return self._get_sequence.pop(0)
        return self._get_result if self._get_result is not None else {}

    def post_multipart(
        self, url: str, fields: dict[str, str], file: tuple[str, bytes] | None, *, context: str
    ) -> object:
        self.post_urls.append(url)
        self.post_payloads.append((fields, file))
        return self._post_result


def _public_config() -> TriageConfig:
    return TriageConfig(base_url="https://tria.ge/api/v0", private_base_url=None, api_key="k")


def _private_config() -> TriageConfig:
    return TriageConfig(
        base_url="https://tria.ge/api/v0",
        private_base_url="https://private.tria.ge/api/v0",
        api_key="k",
    )


# -- submit consent gate (R9) + audit (R10) ----------------------------------


def test_submit_refuses_by_default_on_public_cloud() -> None:
    audit = SpyAudit()
    transport = FakeTransport()
    client = TriageClient(_public_config(), transport=transport, audit=audit)
    with pytest.raises(PublicExposureRefused):
        client.submit(b"MZ...", filename="evil.exe")  # defaults: sensitive=True, no opt-in
    assert transport.post_urls == [], "a refused submission must not POST anything"
    assert len(audit.records) == 1
    assert audit.records[0]["action"] == "sandbox.submit"
    assert '"decision": "refused"' in (audit.records[0]["details"] or "")


def test_submit_refuses_sensitive_sample_even_with_opt_in() -> None:
    audit = SpyAudit()
    transport = FakeTransport()
    client = TriageClient(_public_config(), transport=transport, audit=audit)
    with pytest.raises(PublicExposureRefused):
        # Case-derived (sensitive) evidence is NEVER publicly exposed, opt-in or not.
        client.submit(b"MZ", filename="case.exe", allow_public_exposure=True, sensitive=True)
    assert transport.post_urls == []
    assert '"decision": "refused"' in (audit.records[0]["details"] or "")


def test_submit_refuses_non_sensitive_without_opt_in() -> None:
    audit = SpyAudit()
    transport = FakeTransport()
    client = TriageClient(_public_config(), transport=transport, audit=audit)
    with pytest.raises(PublicExposureRefused):
        client.submit(b"MZ", filename="pub.exe", allow_public_exposure=False, sensitive=False)
    assert transport.post_urls == []


def test_submit_proceeds_only_with_opt_in_on_nonsensitive_sample() -> None:
    audit = SpyAudit()
    transport = FakeTransport(post_result={"id": "abc123"})
    client = TriageClient(_public_config(), transport=transport, audit=audit)
    sample_id = client.submit(
        b"MZ", filename="pub.exe", allow_public_exposure=True, sensitive=False
    )
    assert sample_id == "abc123"
    assert transport.post_urls == ["https://tria.ge/api/v0/samples"]
    assert audit.records[0]["action"] == "sandbox.submit"
    assert '"decision": "allowed"' in (audit.records[0]["details"] or "")
    # R1: the bytes submitted are what the caller passed (a copy), never a path to the original.
    fields, file = transport.post_payloads[0]
    assert fields["kind"] == "file" and file == ("pub.exe", b"MZ")


def test_private_endpoint_flips_to_private_by_default() -> None:
    # With TRIAGE_PRIVATE_BASE_URL configured, a sensitive sample submits privately with NO opt-in.
    audit = SpyAudit()
    transport = FakeTransport(post_result={"id": "priv-1"})
    client = TriageClient(_private_config(), transport=transport, audit=audit)
    sample_id = client.submit(b"MZ", filename="case.exe")  # sensitive=True, no opt-in
    assert sample_id == "priv-1"
    assert transport.post_urls == ["https://private.tria.ge/api/v0/samples"]
    details = audit.records[0]["details"] or ""
    assert '"decision": "allowed"' in details and '"exposure": "private"' in details


def test_submit_without_audit_sink_is_refused_not_performed() -> None:
    transport = FakeTransport()
    client = TriageClient(_public_config(), transport=transport, audit=None)
    with pytest.raises(SubmissionNotAuditableError):
        client.submit(b"MZ", filename="pub.exe", allow_public_exposure=True, sensitive=False)
    assert transport.post_urls == [], "no submission may occur when it cannot be audited"


# -- import (safe, audited) --------------------------------------------------


def test_import_public_is_audited_and_posts_import_kind() -> None:
    audit = SpyAudit()
    transport = FakeTransport(post_result={"id": "imp-1"})
    client = TriageClient(_public_config(), transport=transport, audit=audit)
    sample_id = client.import_public("https://tria.ge/abc/analysis")
    assert sample_id == "imp-1"
    fields, _file = transport.post_payloads[0]
    assert fields == {"kind": "import", "url": "https://tria.ge/abc/analysis"}
    assert audit.records[0]["action"] == "sandbox.import"


# -- read-only: the raw-sample endpoint is unreachable -----------------------


def test_transport_refuses_the_raw_sample_endpoint() -> None:
    transport = HttpTriageTransport(api_key="k", timeout_seconds=1.0)
    with pytest.raises(TriageError, match="binary Triage artifact"):
        transport.get_json("https://tria.ge/api/v0/samples/xyz/sample", context="download")


@pytest.mark.parametrize(
    "url",
    [
        "https://tria.ge/api/v0/samples/x/behavioral1/dump.pcap",
        "https://tria.ge/api/v0/samples/x/behavioral1/dump.pcapng",
        "https://tria.ge/api/v0/samples/x/urlscan1/screenshot.png",
        "https://tria.ge/api/v0/samples/x/behavioral1/files/dropped.bin",
        "https://tria.ge/api/v0/samples/x/behavioral1/memory/0.dmp",
    ],
)
def test_transport_refuses_every_binary_artifact_url(url: str) -> None:
    transport = HttpTriageTransport(api_key="k", timeout_seconds=1.0)
    with pytest.raises(TriageError):
        transport.get_json(url, context="artifact")


def test_client_exposes_no_raw_sample_method() -> None:
    client = TriageClient(_public_config(), transport=FakeTransport())
    for forbidden in ("download", "download_sample", "get_sample", "sample_bytes", "fetch_sample"):
        assert not hasattr(client, forbidden), f"{forbidden} must not exist (no raw-malware path)"


def test_reads_never_hit_the_raw_sample_path() -> None:
    transport = FakeTransport(get_result={"status": "reported", "data": [], "sample": {"id": "x"}})
    client = TriageClient(_public_config(), transport=transport, audit=SpyAudit())
    client.search("family:lockbit")
    client.report("x")
    client.sample_status("x")
    assert all(not url.endswith("/sample") for url in transport.get_urls)


# -- TriageSource (read-only lookup for IOC Search) --------------------------


def test_triage_source_reports_present_and_never_submits() -> None:
    transport = FakeTransport(get_result={"data": [{"id": "s1", "family": ["lockbit"]}]})
    source = TriageSource(TriageClient(_public_config(), transport=transport))
    report = source.lookup(_HASH)
    assert report.present is True
    assert report.source == "Triage"
    assert [f.name for f in report.families] == ["lockbit"]
    assert transport.post_urls == [], "the read-only source must never submit"
    assert transport.get_urls and "search" in transport.get_urls[0]


def test_triage_source_absent_hash_is_not_found() -> None:
    transport = FakeTransport(get_result={"data": []})
    source = TriageSource(TriageClient(_public_config(), transport=transport))
    report = source.lookup(_HASH)
    assert report.present is False
    assert report.status == "not_found"
    assert transport.post_urls == []


# -- error-code branching (NOT_FOUND vs REPORT_NOT_AVAILABLE vs 409) ----------


def test_report_and_status_reject_non_object_bodies() -> None:
    client = TriageClient(_public_config(), transport=FakeTransport(get_result="not-json-object"))
    with pytest.raises(TriageError):
        client.report("x")
    with pytest.raises(TriageError):
        client.sample_status("x")


def test_poll_returns_current_status() -> None:
    client = TriageClient(
        _public_config(), transport=FakeTransport(get_result={"status": "running"})
    )
    assert client.poll("x") == "running"


def test_submit_response_without_id_is_loud() -> None:
    transport = FakeTransport(post_result={})  # no "id"
    client = TriageClient(_public_config(), transport=transport, audit=SpyAudit())
    with pytest.raises(TriageError, match="no sample id"):
        client.submit(b"MZ", filename="pub.exe", allow_public_exposure=True, sensitive=False)


def test_map_triage_error_generic_and_message() -> None:
    generic = map_triage_error(500, {"message": "boom"}, "ctx")
    assert type(generic) is TriageError and "boom" in str(generic)
    assert type(map_triage_error(503, None, "ctx")) is TriageError


def test_triage_source_handles_string_family_and_dedups() -> None:
    transport = FakeTransport(
        get_result={"data": [{"id": "a", "family": "emotet"}, {"id": "b", "family": ["emotet"]}]}
    )
    source = TriageSource(TriageClient(_public_config(), transport=transport))
    report = source.lookup(_HASH)
    assert [f.name for f in report.families] == ["emotet"]  # string form + dedup across results


def test_map_triage_error_branches_distinctly() -> None:
    assert isinstance(map_triage_error(404, {"error": "NOT_FOUND"}, "x"), SampleNotFoundError)
    assert isinstance(
        map_triage_error(404, {"error": "REPORT_NOT_AVAILABLE"}, "x"), ReportNotAvailableError
    )
    assert isinstance(
        map_triage_error(409, {"error": "PROFILE_NOT_SETTABLE"}, "x"), ProfileNotSettableError
    )
    assert isinstance(map_triage_error(401, {}, "x"), TriageAuthError)
    assert isinstance(map_triage_error(429, {}, "x"), TriageRateLimitedError)
    # A bare 404 with no code is treated as "sample missing", not "report not ready".
    assert isinstance(map_triage_error(404, None, "x"), SampleNotFoundError)


class _FakeHttpOpener:
    """A urllib opener stand-in that raises a canned HTTPError (for transport-level mapping)."""

    def __init__(self, code: int, body: dict[str, Any]) -> None:
        self._code = code
        self._body = body

    def open(self, request: object, timeout: float | None = None) -> object:
        import json as _json

        raise urllib.error.HTTPError(
            "https://tria.ge/api/v0/samples/x/overview.json",
            self._code,
            "err",
            {},  # type: ignore[arg-type]
            io.BytesIO(_json.dumps(self._body).encode("utf-8")),
        )


def test_report_raises_report_not_available_distinctly() -> None:
    opener = _FakeHttpOpener(404, {"error": "REPORT_NOT_AVAILABLE"})
    transport = HttpTriageTransport(api_key="k", timeout_seconds=1.0, opener=opener)  # type: ignore[arg-type]
    client = TriageClient(_public_config(), transport=transport)
    with pytest.raises(ReportNotAvailableError):
        client.report("x")


def test_report_raises_sample_not_found_distinctly() -> None:
    opener = _FakeHttpOpener(404, {"error": "NOT_FOUND"})
    transport = HttpTriageTransport(api_key="k", timeout_seconds=1.0, opener=opener)  # type: ignore[arg-type]
    client = TriageClient(_public_config(), transport=transport)
    with pytest.raises(SampleNotFoundError):
        client.report("x")


# -- poll / await_report -----------------------------------------------------


def test_await_report_returns_on_reported() -> None:
    transport = FakeTransport(
        get_sequence=[
            {"status": "pending"},
            {"status": "running"},
            {"status": "reported", "id": "x"},
        ]
    )
    calls = {"n": 0}

    def clock() -> float:
        return float(calls["n"])

    client = TriageClient(
        _public_config(),
        transport=transport,
        sleep=lambda _s: calls.__setitem__("n", calls["n"] + 1),
        clock=clock,
    )
    sample = client.await_report("x")
    assert sample["status"] == "reported"


def test_await_report_raises_on_failed() -> None:
    transport = FakeTransport(get_sequence=[{"status": "failed"}])
    client = TriageClient(_public_config(), transport=transport, sleep=lambda _s: None)
    with pytest.raises(SampleFailedError):
        client.await_report("x")


class _OkResponse:
    def __init__(self, body: bytes) -> None:
        self._body = body

    def read(self) -> bytes:
        return self._body

    def __enter__(self) -> _OkResponse:
        return self

    def __exit__(self, *_exc: object) -> bool:
        return False


class _OkOpener:
    """A urllib opener stand-in that returns a canned successful JSON body."""

    def __init__(self, body: bytes) -> None:
        self._body = body
        self.requests: list[Any] = []

    def open(self, request: Any, timeout: float | None = None) -> _OkResponse:  # noqa: ANN401
        self.requests.append(request)
        return _OkResponse(self._body)


def test_http_transport_get_success_parses_json() -> None:
    opener = _OkOpener(b'{"data": [{"id": "s1"}]}')
    transport = HttpTriageTransport(api_key="k", timeout_seconds=1.0, opener=opener)  # type: ignore[arg-type]
    client = TriageClient(_public_config(), transport=transport)
    results = client.search("family:lockbit")
    assert results == [{"id": "s1"}]
    # The Bearer key rides in the header (never the URL), and the request targets /search.
    assert opener.requests[0].get_header("Authorization") == "Bearer k"
    assert "/search" in opener.requests[0].full_url


def test_http_transport_post_multipart_encodes_body_and_file() -> None:
    opener = _OkOpener(b'{"id": "abc"}')
    transport = HttpTriageTransport(api_key="k", timeout_seconds=1.0, opener=opener)  # type: ignore[arg-type]
    client = TriageClient(_public_config(), transport=transport, audit=SpyAudit())
    sample_id = client.submit(
        b"MZBYTES", filename="pub.exe", allow_public_exposure=True, sensitive=False
    )
    assert sample_id == "abc"
    request = opener.requests[0]
    assert request.get_header("Content-type", "").startswith("multipart/form-data; boundary=")
    body = request.data
    assert b'name="file"; filename="pub.exe"' in body and b"MZBYTES" in body
    assert b'name="kind"' in body and b"file" in body


def test_await_report_times_out_loudly() -> None:
    transport = FakeTransport(get_result={"status": "pending"})
    ticks = {"n": 0}

    def clock() -> float:
        ticks["n"] += 1
        return float(ticks["n"] * 10_000)  # jump past any deadline immediately

    client = TriageClient(
        TriageConfig(api_key="k", poll_timeout_seconds=1.0),
        transport=transport,
        sleep=lambda _s: None,
        clock=clock,
    )
    with pytest.raises(TriageError):  # AwaitTimeoutError is a TriageError
        client.await_report("x")
