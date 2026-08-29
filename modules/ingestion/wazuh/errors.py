"""Exceptions for the Wazuh alert-feed source. Failures surface as typed states, never a crash.

Wazuh is a READ-ONLY alert source: QAIF reads alerts FROM the Wazuh Indexer and never writes back.
So the only failure modes are read failures, and each maps to a clean "unavailable" feed at the
module boundary (never a 500): the box is off (:class:`WazuhUnavailableError`), the credentials are
wrong (:class:`WazuhAuthError`), or the source is not configured at all
(:class:`WazuhNotConfiguredError` — dormant). An *unexpected* bug is NOT one of these and is left to
surface (R: forensic failures must never be silently swallowed).
"""

from __future__ import annotations


class WazuhError(Exception):
    """Base class for Wazuh-source failures — all read failures, never a write."""


class WazuhNotConfiguredError(WazuhError):
    """The Wazuh source is not configured (URL/user/password absent) — dormant, not an error.

    Mirrors an unconfigured CTI source: the feed degrades to a clean dormant state and the endpoint
    reports it, rather than crashing or fabricating data."""


class WazuhAuthError(WazuhError):
    """The Indexer rejected the basic-auth credentials (HTTP 401/403)."""


class WazuhUnavailableError(WazuhError):
    """The Indexer could not be reached or answered unusably (connection error / 5xx / bad body).

    The coworker's box being off is the expected case: the feed degrades to "unavailable", never a
    crash."""
