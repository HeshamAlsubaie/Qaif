"""Errors raised by the report generator. Forensic failures surface — they are never swallowed."""

from __future__ import annotations


class ReportError(Exception):
    """Base class for report-generation failures."""


class CaseNotFoundError(ReportError):
    """The requested case does not exist — a report over a missing case is meaningless."""
