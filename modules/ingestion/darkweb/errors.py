"""Exceptions for the darkweb ingestion module — the highest-sensitivity module.

Every failure mode here is a *loud* failure: a legal or isolation constraint that
degrades silently is worse than one that never shipped.
"""

from __future__ import annotations


class DarkwebError(Exception):
    """Base class for darkweb-module failures."""


class DirectAccessNotAuthorizedError(DarkwebError):
    """Direct onion access was requested, which this build does not provide.

    Raised (never silently ignored, never silently enabled) when a config flag
    asks for direct onion access. This build ships feeds-only; direct access
    would require a per-case legal-authorization flag naming the authorizing
    party, which is out of scope here.
    """


class NetworkIsolationError(DarkwebError):
    """The feed client was pointed at a host that is not an allowlisted feed.

    The darkweb egress is structurally isolated from the evidence store; any
    attempt to reach a non-feed host (including the evidence/MinIO endpoint)
    raises rather than connecting.
    """


class FeedError(DarkwebError):
    """A CTI/leak feed could not be fetched or parsed."""
