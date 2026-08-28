"""Exceptions for the timeline reconciliation (correlation.timeline)."""

from __future__ import annotations

__all__ = ["CorrelationTimelineError"]


class CorrelationTimelineError(Exception):
    """Base class for timeline reconciliation failures."""
