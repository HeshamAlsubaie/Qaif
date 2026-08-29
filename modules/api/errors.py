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


class PromoterRequiredError(ApiError):
    """A promotion could not be attributed to an investigator (→ 422, R10).

    Distinct from :class:`ApproverRequiredError`: promotion is the INVESTIGATOR opening a case from
    their own work, not a human approving an AI claim. So it is unrelated to the AI-review approver
    knob (``API_APPROVER_IDENTITY``) — it fails ONLY when no promoter can be resolved from auth, the
    request (field/header), or the promoter default, and carries its own promote-specific message.
    """


class OpenerRequiredError(ApiError):
    """A case-open request could not be attributed to an investigator (→ 422, R10).

    A case cannot be opened anonymously — its genesis custody event must name who opened it. Mirrors
    :class:`PromoterRequiredError` (same investigator-identity resolution) but for ``POST /cases``:
    it fails when no opener can be resolved from auth, the request (field/header), or the configured
    identity fallback."""


class ActorRequiredError(ApiError):
    """An add-to-case request could not be attributed to an investigator (→ 422, R10).

    Collecting evidence into a case cannot be anonymous — the ACQUIRED custody event must name who
    collected it. Mirrors :class:`PromoterRequiredError`/:class:`OpenerRequiredError` (same
    investigator-identity resolution) but for ``POST /cases/{case_id}/evidence``."""


class PromoteError(ApiError):
    """A promotion request is well-formed but cannot be honoured (→ 400).

    E.g. the indicator has no canonical entity type, so it cannot be ingested as an entity. It is a
    client-correctable request problem, distinct from a missing case (404) or a bug (500)."""


class ForbiddenRoleError(ApiError):
    """A request lacks the role required for the action it attempted (→ 403).

    The two write routes (R6 review, promote) require the Investigator role; a Viewer (the
    fail-closed default) hitting either is refused HERE, before any state change — no evidence, no
    custody, no audit row is written. Reads are ungated, so a Viewer investigates freely."""


class ReadOnlyViolationError(ApiError):
    """A session on the read path attempted to flush a write — a bug the guard refuses (R5)."""


class SandboxRefusedError(ApiError):
    """The Triage submit gate refused a PUBLIC sandbox submission (→ 403).

    Surfaced honestly, never forced: the public landing path opts into public analysis by passing
    ``allow_public_exposure=True`` through the client's OWN ``_decide`` gate, but if that gate still
    refuses (e.g. a private-only deployment, or a future policy), the refusal is reported as-is.
    This is the client's consent decision, not a QAIF bug — so it is a clean 403, never a 500."""


class SandboxUnavailableError(ApiError):
    """The Triage sandbox is unreachable, unconfigured, or errored (→ 502).

    The public sandbox path depends on an EXTERNAL service (Triage). When it is down, not
    configured, rate-limited, or rejects auth, that is an upstream-dependency failure — a clean 502
    Bad Gateway with an honest (key-redacted) detail, never a leaking 500."""


class SandboxSampleNotFoundError(ApiError):
    """No Triage sample exists for the polled id (→ 404).

    Distinct from :class:`SandboxUnavailableError`: the sandbox answered, and the answer is that
    this sample id is unknown — a clean 404, not an upstream failure."""
