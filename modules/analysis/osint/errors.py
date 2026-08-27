"""Exceptions for the passive-OSINT enrichment module.

Every failure here is a *loud* failure. A lookup that silently degrades — a source
error swallowed, a throttle hidden, an HTTP-200 ``success:false`` body parsed as if it
were data — is a forensic defect, so each condition raises rather than returning a
partial-but-unmarked result. A source having *no data* on an indicator (Shodan 404, OTX
404, AbuseIPDB no reports, IPQS credits exhausted) is NOT a failure: it is a finding,
expressed in the module's output, not an exception.

The OSINT sources reuse the crypto module's :class:`DataSourceError` /
:class:`RateLimitedError` so a throttle or transport fault surfaces identically to every
other external lookup; only the reference-parsing failure is OSINT-specific. Both are
listed in ``__all__`` so they are an explicit (not implicit) re-export under
``no_implicit_reexport`` (mypy --strict).
"""

from __future__ import annotations

from modules.analysis.crypto.errors import DataSourceError, RateLimitedError

__all__ = [
    "DataSourceError",
    "OsintError",
    "OsintReferenceError",
    "RateLimitedError",
]


class OsintError(Exception):
    """Base class for passive-OSINT enrichment failures."""


class OsintReferenceError(OsintError):
    """The case reference did not name a usable IP address or domain indicator.

    Raised when ``supports()`` accepted the evidence type but the reference payload does
    not carry a parseable IPv4/IPv6 address (for an IP indicator) or a non-empty domain
    (for a domain indicator).
    """
