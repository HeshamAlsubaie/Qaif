"""Exceptions for the keyword-collection fan-out orchestrator.

A collection that silently drops a source, swallows a source error, or invents a hit is a
forensic defect. A source failing (missing key, throttle, transport) is surfaced as an
explicit ModuleError plus a finding — never hidden — and a source having zero results is a
finding, not silence. Only the reference-parsing failure is collection-specific; the source
backends raise the crypto module's :class:`DataSourceError`, re-exported here so a fan-out
failure surfaces identically to every other external lookup.
"""

from __future__ import annotations

from modules.analysis.crypto.errors import DataSourceError

__all__ = [
    "DataSourceError",
    "KeywordCollectionError",
    "KeywordReferenceError",
]


class KeywordCollectionError(Exception):
    """Base class for keyword-collection failures."""


class KeywordReferenceError(KeywordCollectionError):
    """The case reference did not name a usable free-text keyword to search for.

    Raised when ``supports()`` accepted the evidence type but the reference payload carries no
    non-empty keyword string (a bare keyword, or a ``{"keyword"|"term"|"query"|"q": ...}`` JSON).
    """
