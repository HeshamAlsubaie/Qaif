"""Triage malware-sandbox source (Layer 1 ingestion): ``ingestion.sandbox``, probabilistic.

A read-first, submit-gated connector to the Hatching Triage cloud sandbox, built against the
documented v0 API only. Three safety properties are enforced structurally, not by policy:

* **No raw-malware download path exists.** There is no method that fetches ``/samples/{id}/sample``
  (live malware bytes), and the transport refuses any binary-artifact URL. QAIF reads JSON reports
  (``overview.json``) only — never the sample (the spec's handling_warning).
* **Submission refuses by default (R9).** ``TriageClient.submit``
  will not expose a sample on the public cloud unless the caller explicitly opts in for a
  non-sensitive/already-public sample; configuring ``TRIAGE_PRIVATE_BASE_URL`` flips it to
  private-by-default with no code change. Every submit attempt — allowed or refused — is audited
  (R10).
* **Everything the sandbox reports is probabilistic (R4)** — the sandbox *observed* a behaviour in
  one detonation; it did not prove a fact. Entities/relationships/findings carry confidences and
  cite the Triage report.

:class:`~modules.ingestion.sandbox.triage.TriageSource` is the read-only reputation adapter the
``modules.lookup`` IOC-Search dispatcher adds to its HASH sources (``lookup(file_hash)`` -> "does
Triage hold a public report for this hash?"). It only ever searches — it never submits.
"""

from __future__ import annotations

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
    TriageReferenceError,
)
from .module import SandboxModule, build_module
from .normalize import normalize_overview
from .triage import (
    AuditSink,
    HttpTriageTransport,
    SubmissionDecision,
    TriageClient,
    TriageSource,
    TriageTransport,
    map_triage_error,
)

__all__ = [
    "AuditSink",
    "AwaitTimeoutError",
    "HttpTriageTransport",
    "ProfileNotSettableError",
    "PublicExposureRefused",
    "ReportNotAvailableError",
    "SampleFailedError",
    "SampleNotFoundError",
    "SandboxModule",
    "SubmissionDecision",
    "SubmissionNotAuditableError",
    "TriageAuthError",
    "TriageClient",
    "TriageConfig",
    "TriageError",
    "TriageRateLimitedError",
    "TriageReferenceError",
    "TriageSource",
    "TriageTransport",
    "build_module",
    "map_triage_error",
    "normalize_overview",
]
