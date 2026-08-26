"""Exceptions for the CTI ingestion module. Failures surface, never swallowed."""

from __future__ import annotations


class CtiError(Exception):
    """Base class for CTI-module failures."""


class CtiConfigError(CtiError):
    """A required CTI source (MISP) is unconfigured or misconfigured.

    OpenCTI is optional and its absence is never an error; MISP is the primary
    source and its absence, when a query is attempted, is a configuration fault.
    """


class CtiSourceError(CtiError):
    """A configured CTI source failed to answer a query.

    Raised so a source outage surfaces rather than silently producing an empty
    result that would read as "this indicator is unknown to CTI".
    """
