"""API-layer errors. Forensic failures surface as clean HTTP status codes — never a leaking 500.

These are thin domain errors the app maps to responses: a missing case or suggestion is a 404, a
bad review body is a 422, and a read path that attempts a write is a hard internal failure (a bug,
never silently tolerated — R5 defense in depth). Any *unexpected* exception is caught by the app's
catch-all handler and returned as a generic 500 with no internal detail.
"""

from __future__ import annotations


class ApiError(Exception):
    """Base class for API-layer failures."""


class CaseNotFoundError(ApiError):
    """The requested case does not exist (→ 404)."""


class SuggestionNotFoundError(ApiError):
    """The requested AI suggestion does not exist within the case (→ 404)."""


class ApproverRequiredError(ApiError):
    """A review was submitted with no approver and no configured fallback identity (→ 422, R6)."""


class ReadOnlyViolationError(ApiError):
    """A session on the read path attempted to flush a write — a bug the guard refuses (R5)."""
