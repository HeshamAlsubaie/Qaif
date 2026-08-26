"""Exceptions for the crypto-tracing module.

Every failure here is a *loud* failure. A trace that silently degrades — a hop
dropped, a rate-limit swallowed, a backend error hidden — is a forensic defect,
so each condition raises rather than returning a partial-but-unmarked result.
"""

from __future__ import annotations


class CryptoTraceError(Exception):
    """Base class for crypto-tracing failures."""


class DataSourceError(CryptoTraceError):
    """A blockchain data source could not be read or its response not parsed.

    Raised for network failures, non-JSON responses, and API-reported errors.
    Never swallowed: a hop that could not be resolved must surface, not vanish.
    """


class RateLimitedError(DataSourceError):
    """A data source rejected the request for rate-limiting reasons (HTTP 429).

    A distinct subclass so a caller (e.g. the Bitcoin fallback) can react to a
    throttle specifically — switching to the keyless fallback backend — while a
    generic :class:`DataSourceError` still triggers the same fallback.
    """


class ReferenceError(CryptoTraceError):
    """The case reference did not name a traceable wallet address or txid.

    Raised when ``supports()`` accepted the evidence type but the reference
    payload does not carry a usable seed (address/txid) and chain.
    """
