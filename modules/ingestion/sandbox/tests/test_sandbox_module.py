"""Unit tests for the sandbox ingestion module: offline ingest + fetch-by-id, custody + audit.

Proves ``analyze()`` ingests a completed report into a probabilistic ModuleResult, writes the
report-of-record as a SHA-256-hashed Artifact (R2), and — on the fetch path — records the external
lookup to audit (R9/R10). No submission and no raw-sample download is anywhere in the ingest path.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

import pytest

from core.contracts import EntityType, validate_result
from core.evidence.view import EvidenceView
from modules.ingestion.sandbox import (
    SandboxModule,
    TriageClient,
    TriageConfig,
    TriageError,
    TriageReferenceError,
)
from modules.ingestion.sandbox.tests.test_triage_client import FakeTransport, SpyAudit

_OVERVIEW: dict[str, Any] = {
    "sample": {"id": "250101-abcdef", "target": "invoice.exe", "sha256": "b" * 64, "score": 10},
    "analysis": {"score": 10, "family": ["lockbit"]},
    "signatures": [{"name": "Drops ransom note", "ttp": ["T1486"]}],
    "extracted": [{"config": {"family": "lockbit", "c2": ["198.51.100.9:443"]}}],
    "targets": [{"iocs": {"domains": ["evil.example.com"]}, "family": ["lockbit"]}],
}


def _evidence(
    tmp_path: Path, payload: dict[str, Any], *, evidence_type: str = "triage-report"
) -> EvidenceView:
    ref = tmp_path / "ref.json"
    raw = json.dumps(payload).encode("utf-8")
    ref.write_bytes(raw)
    return EvidenceView(
        evidence_id="EV-SB-9",
        sha256=hashlib.sha256(raw).hexdigest(),
        copy_path=ref,
        original_filename="overview.json",
        evidence_type=evidence_type,
        size_bytes=len(raw),
    )


def test_supports_triage_report_types(tmp_path: Path) -> None:
    module = SandboxModule(TriageConfig())
    assert module.supports(_evidence(tmp_path, _OVERVIEW)) is True
    assert module.supports(_evidence(tmp_path, _OVERVIEW, evidence_type="pcap")) is False


def test_analyze_offline_report_is_probabilistic_with_hashed_artifact(tmp_path: Path) -> None:
    module = SandboxModule(TriageConfig())
    evidence = _evidence(tmp_path, _OVERVIEW)
    workdir = tmp_path / "work"
    result = module.analyze(evidence, workdir)

    assert result.output_type == "probabilistic"
    validate_result(module.output_type, result)  # confidence on every entity/relationship (R4)
    assert result.entities and result.findings

    # R2: the report-of-record is written into the workdir and hashed.
    assert len(result.artifacts) == 1
    artifact = result.artifacts[0]
    assert artifact.path.is_file()
    assert artifact.sha256 == hashlib.sha256(artifact.path.read_bytes()).hexdigest()
    assert artifact.evidence_id == "EV-SB-9"
    assert artifact.attributes["source"] == "triage"

    hashes = {e.normalized_value for e in result.entities if e.entity_type is EntityType.FILE_HASH}
    assert "b" * 64 in hashes


def test_analyze_fetch_by_sample_id_uses_client_and_audits(tmp_path: Path) -> None:
    # A {"sample_id": ...} reference fetches the completed report via the read-only client.
    transport = FakeTransport(get_result=_OVERVIEW)
    audit = SpyAudit()
    client = TriageClient(TriageConfig(api_key="k"), transport=transport, audit=audit)
    module = SandboxModule(TriageConfig(api_key="k"), client=client, audit=audit)

    evidence = _evidence(tmp_path, {"sample_id": "250101-abcdef"})
    result = module.analyze(evidence, tmp_path / "work")

    assert result.output_type == "probabilistic"
    assert result.artifacts and result.artifacts[0].sha256
    # The external report fetch was recorded (R9/R10).
    assert any(r["action"] == "sandbox.report.fetch" for r in audit.records)
    # The fetch was a READ (overview.json), never a submit.
    assert transport.post_urls == []
    assert any("overview.json" in url for url in transport.get_urls)


def test_analyze_rejects_a_non_triage_reference(tmp_path: Path) -> None:
    module = SandboxModule(TriageConfig())
    evidence = _evidence(tmp_path, {"unrelated": "payload"})
    with pytest.raises(TriageReferenceError):
        module.analyze(evidence, tmp_path / "work")


def test_analyze_rejects_empty_reference(tmp_path: Path) -> None:
    ref = tmp_path / "empty.json"
    ref.write_text("", encoding="utf-8")
    evidence = EvidenceView(
        evidence_id="EV-SB-0",
        sha256="a" * 64,
        copy_path=ref,
        original_filename="empty.json",
        evidence_type="triage-report",
        size_bytes=0,
    )
    with pytest.raises(TriageReferenceError):
        SandboxModule(TriageConfig()).analyze(evidence, tmp_path / "work")


def test_analyze_rejects_invalid_json(tmp_path: Path) -> None:
    ref = tmp_path / "bad.json"
    ref.write_text("{not valid json", encoding="utf-8")
    evidence = EvidenceView(
        evidence_id="EV-SB-2",
        sha256="a" * 64,
        copy_path=ref,
        original_filename="bad.json",
        evidence_type="triage-report",
        size_bytes=15,
    )
    with pytest.raises(TriageReferenceError):
        SandboxModule(TriageConfig()).analyze(evidence, tmp_path / "work")


def test_analyze_rejects_a_json_array(tmp_path: Path) -> None:
    ref = tmp_path / "arr.json"
    ref.write_text("[1, 2, 3]", encoding="utf-8")
    evidence = EvidenceView(
        evidence_id="EV-SB-3",
        sha256="a" * 64,
        copy_path=ref,
        original_filename="arr.json",
        evidence_type="triage-report",
        size_bytes=9,
    )
    with pytest.raises(TriageReferenceError):
        SandboxModule(TriageConfig()).analyze(evidence, tmp_path / "work")


def test_analyze_rejects_missing_file(tmp_path: Path) -> None:
    evidence = EvidenceView(
        evidence_id="EV-SB-4",
        sha256="a" * 64,
        copy_path=tmp_path / "does-not-exist.json",
        original_filename="missing.json",
        evidence_type="triage-report",
        size_bytes=0,
    )
    with pytest.raises(TriageReferenceError):
        SandboxModule(TriageConfig()).analyze(evidence, tmp_path / "work")


def test_artifact_sample_id_is_filename_safe(tmp_path: Path) -> None:
    # A report with no sample id still produces a hashed artifact named safely ('unknown').
    overview = {"analysis": {"family": ["lockbit"]}, "signatures": []}
    module = SandboxModule(TriageConfig())
    result = module.analyze(_evidence(tmp_path, overview), tmp_path / "work")
    assert result.artifacts[0].path.name == "triage_overview_unknown.json"


def test_module_has_no_submit_or_download_path() -> None:
    module = SandboxModule(TriageConfig())
    for forbidden in ("submit", "download", "download_sample", "get_sample"):
        assert not hasattr(module, forbidden), f"the ingest module must not expose {forbidden}"


def test_fetch_path_report_not_available_propagates(tmp_path: Path) -> None:
    from modules.ingestion.sandbox import ReportNotAvailableError

    error = ReportNotAvailableError("overview x: HTTP 404 REPORT_NOT_AVAILABLE")
    transport = FakeTransport(get_error=error)
    client = TriageClient(TriageConfig(api_key="k"), transport=transport, audit=SpyAudit())
    module = SandboxModule(TriageConfig(api_key="k"), client=client, audit=SpyAudit())
    evidence = _evidence(tmp_path, {"sample_id": "x"})
    with pytest.raises(
        TriageError
    ):  # ReportNotAvailableError is a TriageError — surfaced, not swallowed
        module.analyze(evidence, tmp_path / "work")
