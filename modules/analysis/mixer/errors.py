"""Exceptions for the mixer/clustering analysis module.

Every failure here is a *loud* failure. This module adds interpretation on top of
the crypto engine's raw facts; if the input subgraph it is handed cannot be read,
that must surface as an error — never as a silently-empty or partial inference that
an investigator could mistake for "no clustering found".
"""

from __future__ import annotations


class MixerAnalysisError(Exception):
    """Base class for mixer/clustering analysis failures."""


class GraphInputError(MixerAnalysisError):
    """The provided crypto subgraph could not be read or parsed.

    Raised when ``supports()`` accepted the evidence type but the serialized
    subgraph at ``copy_path`` is missing, empty, not the expected JSON bundle, or
    carries no crypto entities to interpret. A subgraph that cannot be read is a
    hard failure, not an empty result.
    """
