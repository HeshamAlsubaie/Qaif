"""Exceptions for the evidence core. Forensic failures surface, never swallowed."""

from __future__ import annotations


class EvidenceError(Exception):
    """Base class for all evidence-core failures."""


class EvidenceConfigError(EvidenceError):
    """A required configuration value (endpoint, credential, bucket) is missing."""


class EvidenceStoreMisconfigured(EvidenceError):
    """The object store is not safe for evidence.

    Raised when the evidence bucket exists but does not enforce object-lock (WORM)
    in COMPLIANCE mode. Object-lock cannot be enabled on an existing bucket, so
    this is unrecoverable in place — the bucket must be recreated. We fail loudly
    rather than write evidence into a silently unprotected store (R2).
    """


class EvidenceIntegrityError(EvidenceError):
    """A stored object's recomputed SHA-256 does not match its recorded hash (R2).

    A hard failure, never a warning. The verified-copy path raises this and
    never returns a path when it is raised.
    """


class EvidenceNotFoundError(EvidenceError):
    """No evidence row exists for the requested evidence_id."""
