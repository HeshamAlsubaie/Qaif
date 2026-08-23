"""The read-only evidence view handed to a forensic module (Layer 2 -> module).

:class:`EvidenceView` is the concrete counterpart of the
``core.contracts.Evidence`` protocol: it carries the path to the *verified copy*
and the metadata a module needs to decide support and record provenance — and
nothing else. No chain of custody, no storage handle, no database session. This
is the whole surface a module is allowed to see (R1): it opens ``copy_path`` and
never the original evidence object.

The analysis orchestrator builds one view per module run, from a persisted
evidence row plus the copy returned by ``EvidenceStore.get_verified_copy``.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from core.db.models import Evidence as EvidenceRecord


@dataclass(frozen=True)
class EvidenceView:
    """Immutable, read-only view of one evidence item for a module (§4).

    Structurally satisfies ``core.contracts.Evidence``. ``evidence_id`` is the
    string form of the persisted row id; ``copy_path`` is a re-verified copy in
    the module's workdir, never the original.
    """

    evidence_id: str
    sha256: str
    copy_path: Path
    original_filename: str
    evidence_type: str
    size_bytes: int

    @classmethod
    def from_record(cls, record: EvidenceRecord, copy_path: Path) -> EvidenceView:
        """Build a view from a persisted evidence row and its verified-copy path.

        *copy_path* must be the path returned by
        ``EvidenceStore.get_verified_copy`` — a copy whose SHA-256 was re-verified
        against the recorded hash (R1/R2), placed in the module's workdir. This
        method does no I/O and touches no original.
        """
        return cls(
            evidence_id=str(record.id),
            sha256=record.sha256,
            copy_path=copy_path,
            original_filename=record.original_filename,
            evidence_type=record.evidence_type,
            size_bytes=record.size_bytes,
        )
