"""Exceptions for the attribution engine (correlation.attribution)."""

from __future__ import annotations

__all__ = ["CorrelationAttributionError"]


class CorrelationAttributionError(Exception):
    """Base class for attribution failures."""
