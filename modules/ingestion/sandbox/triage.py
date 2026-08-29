"""The Triage malware-sandbox client — read-first, submit-gated, structurally safe.

Built against the documented Triage v0 API only (:file:`triage_endpoints.json`). Three hard
safety properties are enforced *structurally*, not by policy:

1. **No raw-malware download path exists.** The Triage spec warns that
   ``GET /samples/{id}/sample`` returns live malware bytes straight to disk. This client has NO
   method that fetches it, and the transport REFUSES any URL that resolves to a binary artifact
   (``/sample``, ``dump.pcap``/``.pcapng``, ``screenshot.png``, ``/files/``, ``/memory/``). QAIF
   reads REPORTS (``overview.json``) only — never the sample. The capability is absent, so it
   cannot be enabled by accident.

2. **Submission refuses by default (R9).** On the public cloud a submission is visible to every
   Triage account (the spec's ``privacy_note``), and there is no private flag on the public
   endpoint. :meth:`TriageClient.submit` therefore refuses unless a private endpoint is
   configured, OR the caller passes an explicit ``allow_public_exposure=True`` on a sample flagged
   NON-sensitive/already-public. Configuring ``TRIAGE_PRIVATE_BASE_URL`` flips the whole client to
   private-by-default with no code change (see :class:`TriageConfig`).

3. **Every submit attempt is audited (R10).** Allowed or refused, a submission records one audit
   entry carrying the consent decision BEFORE it proceeds or raises. Submitting with no audit sink
   configured is itself refused — auditing is not optional.

Reads (:meth:`search`, :meth:`import_public`, :meth:`report`, :meth:`await_report`) branch on the
documented error codes: ``404 NOT_FOUND`` (no such sample) and ``404 REPORT_NOT_AVAILABLE`` (report
not ready / analysis failed) are DISTINCT (:func:`map_triage_error`), never collapsed to a bare 404.
The API key is a Bearer header sourced only from the environment (R7), redacted from any error.
"""

from __future__ import annotations

import json
import time
import urllib.error
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any, Protocol, runtime_checkable
from urllib.parse import quote, urlsplit

from modules.analysis.classifier.sources import SourceFamily, SourceReport

from .config import TriageConfig
from .errors import (
    AwaitTimeoutError,
    ProfileNotSettableError,
    PublicExposureRefused,
    ReportNotAvailableError,
    SampleFailedError,
    SampleNotFoundError,
    SubmissionNotAuditableError,
    TriageAuthError,
    TriageError,
    TriageRateLimitedError,
)

# Terminal Triage statuses (triage_endpoints.json sample_statuses).
_STATUS_REPORTED = "reported"
_STATUS_FAILED = "failed"

# URL suffixes/segments that resolve to BINARY artifacts (raw malware, pcaps, dumped files,
# screenshots, memory). The transport refuses them structurally — QAIF reads JSON reports only.
_FORBIDDEN_BINARY_SUFFIXES = ("/sample", ".pcap", ".pcapng", ".png", ".bin")
_FORBIDDEN_BINARY_SEGMENTS = ("/files/", "/memory/")

_SOURCE_TRIAGE = "Triage"


# -- error mapping (branch on the documented code, never the bare status) ----


def map_triage_error(status: int, body: Any, context: str) -> TriageError:  # noqa: ANN401 (error body shape is API-specific)
    """Map a Triage HTTP error ``(status, body)`` to the right typed exception.

    The Triage error body is ``{"error": "<CODE>", "message": "..."}``. The two 404 codes are
    branched separately per the spec: ``REPORT_NOT_AVAILABLE`` (report not ready / failed) is a
    :class:`ReportNotAvailableError`, while ``NOT_FOUND`` (or a bare 404) is a
    :class:`SampleNotFoundError`. ``409`` is ``PROFILE_NOT_SETTABLE``.
    """
    code = body.get("error") if isinstance(body, dict) else None
    message = body.get("message") if isinstance(body, dict) else None
    detail = f"{context}: HTTP {status}"
    if isinstance(code, str):
        detail += f" {code}"
    if isinstance(message, str) and message:
        detail += f" - {message}"
    if status in (401, 403):
        return TriageAuthError(detail)
    if status == 429:
        return TriageRateLimitedError(detail)
    if status == 404:
        if code == "REPORT_NOT_AVAILABLE":
            return ReportNotAvailableError(detail)
        return SampleNotFoundError(detail)
    if status == 409:
        return ProfileNotSettableError(detail)
    return TriageError(detail)


# -- transport seam ----------------------------------------------------------


@runtime_checkable
class TriageTransport(Protocol):
    """The client's view of the network: a JSON GET and a single multipart POST.

    There is deliberately no ``get_bytes`` / download method on this surface — the capability to
    fetch raw malware does not exist, so no client method can reach it.
    """

    def get_json(self, url: str, *, context: str) -> Any: ...  # noqa: ANN401 (API JSON shape varies)

    def post_multipart(
        self,
        url: str,
        fields: dict[str, str],
        file: tuple[str, bytes] | None,
        *,
        context: str,
    ) -> Any: ...  # noqa: ANN401 (API JSON shape varies)


def _reject_binary_url(url: str) -> None:
    """Raise if *url* resolves to a binary artifact endpoint (raw malware / pcap / dump).

    This is the structural block behind safety property (1): even if a caller somehow constructs a
    raw-sample URL, the transport refuses to fetch it. QAIF reads JSON reports only.
    """
    path = (urlsplit(url).path or "").lower()
    if path.endswith(_FORBIDDEN_BINARY_SUFFIXES) or any(
        segment in path for segment in _FORBIDDEN_BINARY_SEGMENTS
    ):
        raise TriageError(
            f"refusing to fetch a binary Triage artifact ({path}); this client reads JSON reports "
            f"only and never downloads raw samples/pcaps/dumps (handling_warning)"
        )


class HttpTriageTransport:
    """Concrete HTTP transport: Bearer auth, JSON-only, 429 back-off, binary-URL refusal.

    A fresh, dedicated urllib opener that shares nothing with the evidence store. The Bearer key
    rides in the ``Authorization`` header (never a URL/query), and is redacted from any raised
    error message (R7). Only two operations exist — a JSON GET and a multipart POST — and the GET
    refuses binary-artifact URLs.
    """

    def __init__(
        self,
        api_key: str | None,
        timeout_seconds: float,
        max_retries: int = 3,
        backoff_base_seconds: float = 1.0,
        opener: urllib.request.OpenerDirector | None = None,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        self._api_key = api_key
        self._timeout = timeout_seconds
        self._max_retries = max_retries
        self._backoff_base = backoff_base_seconds
        self._sleep = sleep
        self._opener = opener or urllib.request.build_opener()

    def _headers(self, extra: dict[str, str] | None = None) -> dict[str, str]:
        headers = {"Accept": "application/json", "User-Agent": "qaif-sandbox/1.0"}
        if self._api_key:
            headers["Authorization"] = f"Bearer {self._api_key}"
        if extra:
            headers.update(extra)
        return headers

    def _redact(self, text: str) -> str:
        return text.replace(self._api_key, "«REDACTED»") if self._api_key else text  # noqa: RUF001

    def get_json(self, url: str, *, context: str) -> Any:  # noqa: ANN401 (API JSON shape varies)
        """GET *url* and parse JSON. Refuses binary-artifact URLs; read-only."""
        _reject_binary_url(url)
        return self._request("GET", url, None, self._headers(), context)

    def post_multipart(
        self,
        url: str,
        fields: dict[str, str],
        file: tuple[str, bytes] | None,
        *,
        context: str,
    ) -> Any:  # noqa: ANN401 (API JSON shape varies)
        """POST a multipart/form-data body to *url* (the only write path — /samples)."""
        content_type, body = _encode_multipart(fields, file)
        headers = self._headers({"Content-Type": content_type})
        return self._request("POST", url, body, headers, context)

    def _request(
        self,
        method: str,
        url: str,
        data: bytes | None,
        headers: dict[str, str],
        context: str,
    ) -> Any:  # noqa: ANN401 (API JSON shape varies)
        attempt = 0
        while True:
            request = urllib.request.Request(url, data=data, method=method, headers=headers)  # noqa: S310 (https API, host is the Triage base)
            try:
                with self._opener.open(request, timeout=self._timeout) as response:
                    raw = response.read().decode("utf-8")
                    return json.loads(raw) if raw else {}
            except urllib.error.HTTPError as exc:
                if exc.code == 429 and attempt < self._max_retries:
                    self._sleep(self._backoff_base * (2**attempt))
                    attempt += 1
                    continue
                raise map_triage_error(
                    exc.code, self._error_body(exc), self._redact(context)
                ) from exc
            except (OSError, ValueError) as exc:
                raise TriageError(
                    f"{self._redact(context)}: transport failure: {self._redact(str(exc))}"
                ) from exc

    @staticmethod
    def _error_body(exc: urllib.error.HTTPError) -> Any:  # noqa: ANN401 (error JSON is API-specific)
        try:
            raw = exc.read()
        except (OSError, ValueError):
            return None
        if not raw:
            return None
        try:
            return json.loads(raw.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            return None


def _encode_multipart(fields: dict[str, str], file: tuple[str, bytes] | None) -> tuple[str, bytes]:
    """Encode *fields* (and an optional named file) as multipart/form-data. No external deps."""
    boundary = "----qaif-sandbox-boundary-7f3a9c"
    lines: list[bytes] = []
    for name, value in fields.items():
        lines.append(f"--{boundary}".encode())
        lines.append(f'Content-Disposition: form-data; name="{name}"'.encode())
        lines.append(b"")
        lines.append(value.encode("utf-8"))
    if file is not None:
        filename, content = file
        lines.append(f"--{boundary}".encode())
        lines.append(f'Content-Disposition: form-data; name="file"; filename="{filename}"'.encode())
        lines.append(b"Content-Type: application/octet-stream")
        lines.append(b"")
        lines.append(content)
    lines.append(f"--{boundary}--".encode())
    lines.append(b"")
    return f"multipart/form-data; boundary={boundary}", b"\r\n".join(lines)


# -- audit sink + consent decision -------------------------------------------


@runtime_checkable
class AuditSink(Protocol):
    """A minimal audit recorder (R10). Production wires this to ``core.audit.record_audit``
    inside a DB session/transaction; tests inject a spy. Every submit/import records one entry."""

    def record(
        self,
        *,
        actor: str,
        action: str,
        target: str,
        case_id: int | None = None,
        details: str | None = None,
    ) -> None: ...


@dataclass(frozen=True)
class SubmissionDecision:
    """The consent decision for one submission attempt — recorded to audit verbatim (R10).

    ``allowed`` is the whole point: ``False`` means the client refuses to submit. ``exposure`` is
    ``"private"`` (private cloud configured), ``"public"`` (would be world-visible), or ``"none"``
    (an import of already-public data). ``reason`` is human-readable and is what lands in the audit
    ``details``. ``host`` is the endpoint that WOULD receive the POST (``None`` when refused).
    """

    allowed: bool
    exposure: str
    reason: str
    host: str | None = None


# -- the client --------------------------------------------------------------


class TriageClient:
    """Read-first Triage client with a single, audited, refuse-by-default submit path."""

    def __init__(
        self,
        config: TriageConfig,
        *,
        transport: TriageTransport | None = None,
        audit: AuditSink | None = None,
        actor: str = "qaif.sandbox",
        case_id: int | None = None,
        sleep: Callable[[float], None] = time.sleep,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._config = config
        self._transport: TriageTransport = transport or HttpTriageTransport(
            config.api_key, config.timeout_seconds, config.max_retries, sleep=sleep
        )
        self._audit = audit
        self._actor = actor
        self._case_id = case_id
        self._sleep = sleep
        self._clock = clock

    # -- reads (safe) --------------------------------------------------------

    def search(self, query: str, *, limit: int = 20) -> list[dict[str, Any]]:
        """Search the Triage corpus (``GET /search``) — READ-ONLY. Returns the sample summaries.

        This is the operation IOC Search reuses (via :class:`TriageSource`): a read of the public
        corpus, never a submission. An empty result set is a normal "no public report" answer.
        """
        url = f"{self._read_base()}/search?query={quote(query)}&limit={int(limit)}"
        body = self._transport.get_json(url, context=f"search {query!r}")
        data = body.get("data") if isinstance(body, dict) else None
        return [item for item in data if isinstance(item, dict)] if isinstance(data, list) else []

    def report(self, sample_id: str) -> dict[str, Any]:
        """Fetch the behavioral overview report (``GET /samples/{id}/overview.json``) — READ-ONLY.

        Raises :class:`SampleNotFoundError` (404 NOT_FOUND) vs :class:`ReportNotAvailableError`
        (404 REPORT_NOT_AVAILABLE) distinctly — a missing sample is not an unready report.
        """
        url = f"{self._read_base()}/samples/{quote(sample_id)}/overview.json"
        body = self._transport.get_json(url, context=f"overview {sample_id}")
        if not isinstance(body, dict):
            raise TriageError(f"overview {sample_id}: unexpected non-object report body")
        return body

    def sample_status(self, sample_id: str) -> dict[str, Any]:
        """Fetch the Sample object (``GET /samples/{id}``) — READ-ONLY. Carries ``status``."""
        url = f"{self._read_base()}/samples/{quote(sample_id)}"
        body = self._transport.get_json(url, context=f"sample {sample_id}")
        if not isinstance(body, dict):
            raise TriageError(f"sample {sample_id}: unexpected non-object body")
        return body

    def poll(self, sample_id: str) -> str:
        """Return the sample's current status string (one read of the Sample object)."""
        status = self.sample_status(sample_id).get("status")
        return status if isinstance(status, str) else ""

    def await_report(self, sample_id: str) -> dict[str, Any]:
        """Poll until a TERMINAL status, then return the Sample object (READ-ONLY).

        Returns the Sample on ``reported``; raises :class:`SampleFailedError` on ``failed`` and
        :class:`AwaitTimeoutError` if the poll ceiling is reached — a terminal state is never
        guessed and a timeout is never a silent give-up.
        """
        deadline = self._clock() + self._config.poll_timeout_seconds
        while True:
            sample = self.sample_status(sample_id)
            status = sample.get("status")
            if status == _STATUS_REPORTED:
                return sample
            if status == _STATUS_FAILED:
                raise SampleFailedError(
                    f"sample {sample_id} reached terminal status 'failed'; no report will exist"
                )
            if self._clock() >= deadline:
                raise AwaitTimeoutError(
                    f"sample {sample_id} did not reach a terminal status within "
                    f"{self._config.poll_timeout_seconds}s (last status {status!r})"
                )
            self._sleep(self._config.poll_interval_seconds)

    def import_public(self, analysis_ref: str) -> str:
        """Pull an EXISTING PUBLIC analysis into the environment (``kind=import``); no new exposure.

        The referenced analysis is already public on tria.ge, so importing it exposes nothing new
        (safe). It is still a state-changing external action, so it is audited (R10). Returns the
        new sample id.
        """
        decision = SubmissionDecision(
            allowed=True,
            exposure="none",
            reason=(
                "import of an existing PUBLIC tria.ge analysis — pulls an already-public "
                "report, exposes no new data"
            ),
            host=self._read_base(),
        )
        self._audit_action("sandbox.import", analysis_ref, decision)
        body = self._transport.post_multipart(
            f"{self._read_base()}/samples",
            {"kind": "import", "url": analysis_ref},
            None,
            context=f"import {analysis_ref}",
        )
        return self._sample_id(body)

    # -- submit (gated + audited) --------------------------------------------

    def submit(
        self,
        sample: bytes,
        *,
        filename: str,
        allow_public_exposure: bool = False,
        sensitive: bool = True,
        kind: str = "file",
    ) -> str:
        """Submit *sample* bytes to Triage — REFUSES by default to prevent public exposure (R9).

        The default posture is refusal. It proceeds only when a private endpoint is configured
        (private-by-default), OR when the caller passes ``allow_public_exposure=True`` on a sample
        explicitly flagged ``sensitive=False`` (non-sensitive/already-public). A sample flagged
        sensitive (the case-evidence default) is NEVER submitted to the public cloud. *sample* is
        the bytes of a COPY — the custodied original is never touched (R1). Every attempt, allowed
        or refused, is audited first (R10); a refusal raises :class:`PublicExposureRefused`.
        """
        decision = self._decide(allow_public_exposure=allow_public_exposure, sensitive=sensitive)
        self._audit_action(
            "sandbox.submit",
            filename,
            decision,
            extra={"sensitive": sensitive, "allow_public_exposure": allow_public_exposure},
        )
        if not decision.allowed or decision.host is None:
            raise PublicExposureRefused(decision.reason)
        fields = {"kind": kind, "target": filename}
        body = self._transport.post_multipart(
            f"{decision.host}/samples", fields, (filename, sample), context=f"submit {filename}"
        )
        return self._sample_id(body)

    def _decide(self, *, allow_public_exposure: bool, sensitive: bool) -> SubmissionDecision:
        """The consent rule (R9): private-configured => private-default, else refuse-by-default."""
        if self._config.private_configured:
            return SubmissionDecision(
                allowed=True,
                exposure="private",
                reason=(
                    "a private-cloud endpoint (TRIAGE_PRIVATE_BASE_URL) is configured; the "
                    "submission is PRIVATE and is not exposed to other Triage accounts"
                ),
                host=self._config.submit_base_url,
            )
        if sensitive:
            return SubmissionDecision(
                allowed=False,
                exposure="public",
                reason=(
                    "sample is flagged sensitive/case-derived and NO private endpoint is "
                    "configured; a public submission would expose it to every Triage account "
                    "(R9) — refusing. Configure TRIAGE_PRIVATE_BASE_URL to submit privately."
                ),
            )
        if not allow_public_exposure:
            return SubmissionDecision(
                allowed=False,
                exposure="public",
                reason=(
                    "public submission exposes the sample to every Triage account (R9); refused "
                    "by default. Pass allow_public_exposure=True only for a non-sensitive, "
                    "already-public sample."
                ),
            )
        return SubmissionDecision(
            allowed=True,
            exposure="public",
            reason=(
                "non-sensitive/already-public sample submitted with explicit "
                "allow_public_exposure=True"
            ),
            host=self._config.submit_base_url,
        )

    def _audit_action(
        self,
        action: str,
        target: str,
        decision: SubmissionDecision,
        extra: dict[str, Any] | None = None,
    ) -> None:
        """Record one audit entry for a write attempt (R10). Refuses if no sink is configured.

        Called BEFORE the POST proceeds or a refusal is raised, so an attempt is always visible.
        With no audit sink there is no way to record the attempt, so the attempt is refused
        (:class:`SubmissionNotAuditableError`) rather than performed unaudited.
        """
        if self._audit is None:
            raise SubmissionNotAuditableError(
                f"refusing {action} for {target!r}: no audit sink configured, and R10 requires "
                f"every submit/import attempt to be recorded"
            )
        details = {
            "decision": "allowed" if decision.allowed else "refused",
            "exposure": decision.exposure,
            "reason": decision.reason,
            "host": decision.host,
            "private_configured": self._config.private_configured,
            **(extra or {}),
        }
        self._audit.record(
            actor=self._actor,
            action=action,
            target=target,
            case_id=self._case_id,
            details=json.dumps(details, sort_keys=True),
        )

    # -- helpers -------------------------------------------------------------

    def _read_base(self) -> str:
        return self._config.base_url.rstrip("/")

    @staticmethod
    def _sample_id(body: Any) -> str:  # noqa: ANN401 (submit response shape is API-specific)
        sample_id = body.get("id") if isinstance(body, dict) else None
        if not isinstance(sample_id, str) or not sample_id:
            raise TriageError("Triage submit/import response carried no sample id")
        return sample_id


# -- read-only adapter for IOC Search (modules.lookup) -----------------------


class TriageSource:
    """A READ-ONLY reputation adapter over :meth:`TriageClient.search` for the IOC-Search fan-out.

    Structurally satisfies ``modules.analysis.classifier.sources.ReputationSource``
    (``source_name`` + ``lookup(file_hash) -> SourceReport``), so the ``modules.lookup``
    dispatcher can add it to its HASH sources with no other change. It answers exactly one
    question — *does Triage hold a public report for this hash?* — by searching the corpus. It
    NEVER submits: it holds a client but only ever calls ``search`` (a read). This is the
    "read-only lookup that falls out of the full client".
    """

    source_name = _SOURCE_TRIAGE

    def __init__(self, client: TriageClient) -> None:
        self._client = client

    def lookup(self, file_hash: str) -> SourceReport:
        """Search Triage for *file_hash*; report whether a public analysis exists. READ-ONLY.

        A hit is ``present=True`` with any family tags the corpus already carries; no match is a
        ``present=False`` report (a finding, not a failure), never a submission.
        """
        results = self._client.search(f"sha256:{file_hash}", limit=5)
        if not results:
            return SourceReport(source=self.source_name, present=False, status="not_found")
        families = self._families(results)
        metadata = {
            "match_count": len(results),
            "sample_ids": [r.get("id") for r in results if isinstance(r.get("id"), str)][:5],
        }
        return SourceReport(
            source=self.source_name,
            present=True,
            status="reported",
            families=families,
            metadata=metadata,
        )

    def _families(self, results: list[dict[str, Any]]) -> tuple[SourceFamily, ...]:
        seen: set[str] = set()
        families: list[SourceFamily] = []
        for item in results:
            for name in self._family_names(item):
                key = name.lower()
                if key in seen:
                    continue
                seen.add(key)
                families.append(
                    SourceFamily(
                        name=name,
                        source=self.source_name,
                        basis="Triage corpus search family tag",
                    )
                )
        return tuple(families)

    @staticmethod
    def _family_names(item: dict[str, Any]) -> list[str]:
        raw = item.get("family")
        if isinstance(raw, list):
            return [f.strip() for f in raw if isinstance(f, str) and f.strip()]
        if isinstance(raw, str) and raw.strip():
            return [raw.strip()]
        return []
