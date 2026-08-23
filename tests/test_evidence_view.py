"""Tests for core.evidence.view.EvidenceView — the module-facing evidence view."""

from __future__ import annotations

from pathlib import Path

from core.contracts import Evidence
from core.db.models import Evidence as EvidenceRecord
from core.evidence.view import EvidenceView


def test_from_record_maps_fields_and_copy_path() -> None:
    # A transient ORM row (no session needed): from_record projects it plus the
    # verified-copy path into the read-only view a module receives.
    record = EvidenceRecord(
        sha256="b" * 64,
        original_filename="mem.raw",
        evidence_type="memory",
        size_bytes=99,
    )
    record.id = 7

    view = EvidenceView.from_record(record, Path("/wd/mem.raw"))

    assert view.evidence_id == "7"  # stringified row id
    assert view.sha256 == "b" * 64
    assert view.original_filename == "mem.raw"
    assert view.evidence_type == "memory"
    assert view.size_bytes == 99
    assert view.copy_path == Path("/wd/mem.raw")
    assert isinstance(view, Evidence)  # structurally satisfies the contract protocol
