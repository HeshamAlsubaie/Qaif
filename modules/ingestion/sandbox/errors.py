"""Exceptions for the Triage sandbox connector — every failure is a LOUD failure.

A sandbox connector that silently degrades — a refused submission treated as sent, a
missing report treated as empty, a throttle swallowed — is a forensic/safety defect. Each
condition below raises rather than returning a partial-but-unmarked result.

The two 404 conditions are deliberately DISTINCT exception types: the Triage spec warns that
``404 NOT_FOUND`` (the sample does not exist) and ``404 REPORT_NOT_AVAILABLE`` (the sample
exists but its report is not ready, or the analysis failed) mean different things, so a caller
must branch on the error *code* and never on the bare HTTP status.
"""

from __future__ import annotations


class TriageError(Exception):
    """Base class for every Triage sandbox failure."""


class TriageAuthError(TriageError):
    """Authentication/authorization failed (HTTP 401/403) — the key is missing or rejected."""


class TriageRateLimitedError(TriageError):
    """Triage throttled the request (HTTP 429) beyond the retry budget."""


class SampleNotFoundError(TriageError):
    """``404 NOT_FOUND`` — the sample id does not exist on Triage.

    Distinct from :class:`ReportNotAvailableError`: this means there is no such sample at all,
    not that a real sample's report is merely not ready yet.
    """


class ReportNotAvailableError(TriageError):
    """``404 REPORT_NOT_AVAILABLE`` — the sample exists but its report is not retrievable.

    The report has not been generated yet (analysis still running) or the analysis failed. It
    is NOT the same as a missing sample, so it is branched separately (the spec is explicit).
    """


class ProfileNotSettableError(TriageError):
    """``409 PROFILE_NOT_SETTABLE`` — the sample is not in ``static_analysis`` / not interactive."""


class SampleFailedError(TriageError):
    """The sample reached the terminal ``failed`` status — no report will ever be produced."""


class AwaitTimeoutError(TriageError):
    """A poll/await for a terminal status exceeded the configured timeout (never a silent stop)."""


class PublicExposureRefused(TriageError):
    """A submission was REFUSED to prevent public-tier exposure of a sample (R9).

    Raised by :meth:`~modules.ingestion.sandbox.triage.TriageClient.submit` whenever the
    consent rules do not permit the submission — the default posture. The refusal is recorded
    to audit BEFORE this is raised, so a refused attempt is always visible (R10).
    """


class SubmissionNotAuditableError(TriageError):
    """A submission was attempted without an audit sink — refused, because R10 requires that
    every submit attempt (allowed or refused) be recorded. Submitting without the ability to
    audit is itself refused rather than performed silently."""


class TriageReferenceError(TriageError):
    """The case reference did not name a usable Triage report or sample id."""
