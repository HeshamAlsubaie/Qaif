"""Exceptions for the graph-build projection (correlation.graph)."""

from __future__ import annotations

from .backend import UnknownRelationshipTypeError

__all__ = [
    "CorrelationGraphError",
    "UnknownRelationshipTypeError",
]


class CorrelationGraphError(Exception):
    """Base class for graph-projection failures."""
