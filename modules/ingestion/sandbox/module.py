"""The Triage sandbox ingestion module — ``ingestion.sandbox``, probabilistic.

Case-based (unlike the case-independent IOC-Search adapter): it ingests a COMPLETED Triage
behavioral report into a case and joins the single case graph. The report is either already the
case evidence (``copy_path`` is the ``overview.json``, read as a verified copy — R1) or is fetched
by sample id through the read-only client (an external lookup — logged, R9/R10). Either way the
report-of-record is written into the workdir and SHA-256 hashed as a reproducible :class:`Artifact`
(R2), which the core stores under append-only custody (R3); the module itself writes to no
database. The report is normalized to PROBABILISTIC entities/relationships/findings (R4) — the
sandbox *observed* behaviour, it did not prove fact — each attributed to the Triage report.

The module NEVER submits and NEVER downloads a raw sample: it consumes a completed report only.
The submit path lives on the client, refuses by default (R9), and is not reachable from ingest.
"""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from core.contracts import (
    Artifact,
    Evidence,
    ModuleResult,
    OutputType,
    validate_result,
)

from .config import TriageConfig
from .errors import TriageReferenceError
from .normalize import normalize_overview
from .triage import AuditSink, TriageClient

_MODULE_ID = "ingestion.sandbox"
_MODULE_VERSION = "1.0.0"
_OUTPUT_TYPE: OutputType = "probabilistic"

# Evidence/reference types this module accepts: a completed Triage report, or a small reference
# naming a Triage sample id to fetch the completed report for.
_SUPPORTED_TYPES = frozenset(
    {
        "triage-report",
        "triage-overview",
        "sandbox-report",
        "sandbox",
        "triage",
        "malware-sandbox-report",
    }
)

# Keys that identify a payload as a Triage overview.json report (any one is sufficient).
_OVERVIEW_KEYS = frozenset({"sample", "targets", "analysis", "signatures", "extracted"})


class SandboxModule:
    """Ingest a completed Triage report into a case as probabilistic indicators (§4)."""

    module_id: str = _MODULE_ID
    module_version: str = _MODULE_VERSION
    output_type: OutputType = _OUTPUT_TYPE

    def __init__(
        self,
        config: TriageConfig,
        *,
        client: TriageClient | None = None,
        audit: AuditSink | None = None,
    ) -> None:
        self._config = config
        # The client is only needed for the fetch-by-sample-id path; it is built lazily so an
        # offline ingest of an already-custodied report needs no network config at all.
        self._client = client
        self._audit = audit

    def supports(self, evidence: Evidence) -> bool:
        """Gate on a Triage/sandbox report evidence/reference type."""
        return evidence.evidence_type.strip().lower() in _SUPPORTED_TYPES

    def analyze(self, evidence: Evidence, workdir: Path) -> ModuleResult:
        """Ingest the completed Triage report and emit the probabilistic subgraph.

        Resolves the report from the verified copy (R1) — either the ``overview.json`` itself or a
        ``{"sample_id": ...}`` reference fetched via the read-only client (R9/R10). Writes the
        report-of-record into *workdir* and hashes it as a reproducible Artifact (R2); the core
        stores it under append-only custody (R3). Normalizes it to probabilistic entities,
        relationships, and findings (R4), each attributed to the Triage report. Never submits and
        never downloads a raw sample.
        """
        overview, raw = self._resolve_report(evidence)
        now = datetime.now(UTC)
        artifact = self._report_artifact(overview, raw, evidence, workdir)
        entities, relationships, findings = normalize_overview(
            overview,
            evidence=evidence,
            module_id=self.module_id,
            confidence=self._config.default_confidence,
            when=now,
        )
        result = ModuleResult(
            output_type=self.output_type,
            entities=entities,
            relationships=relationships,
            findings=findings,
            artifacts=[artifact],
        )
        validate_result(self.output_type, result)  # probabilistic => confidence required (R4)
        return result

    # -- reference resolution ------------------------------------------------

    def _resolve_report(self, evidence: Evidence) -> tuple[dict[str, Any], bytes]:
        """Return ``(overview_dict, canonical_bytes)`` from the verified copy or a fetched report.

        The verified copy (R1) is either the ``overview.json`` report itself, or a small reference
        object ``{"sample_id": "..."}`` whose completed report is fetched via the read-only client.
        """
        path = evidence.copy_path
        if not path.is_file():
            raise TriageReferenceError(
                "sandbox reference file is missing; expected a Triage report"
            )
        raw = path.read_bytes()
        text = raw.decode("utf-8", errors="replace").strip()
        if not text:
            raise TriageReferenceError(
                "sandbox reference is empty; expected a Triage overview.json"
            )
        try:
            payload = json.loads(text)
        except json.JSONDecodeError as exc:
            raise TriageReferenceError(f"sandbox reference is not valid JSON: {exc}") from None
        if not isinstance(payload, dict):
            raise TriageReferenceError("sandbox reference must be a JSON object (a Triage report)")
        if _OVERVIEW_KEYS & payload.keys():
            return payload, raw  # the copy IS the overview.json report
        sample_id = payload.get("sample_id") or payload.get("sampleID") or payload.get("id")
        if isinstance(sample_id, str) and sample_id.strip():
            return self._fetch_report(sample_id.strip(), evidence)
        raise TriageReferenceError(
            "sandbox reference is neither a Triage overview.json nor a {'sample_id': ...} reference"
        )

    def _fetch_report(self, sample_id: str, evidence: Evidence) -> tuple[dict[str, Any], bytes]:
        """Fetch a completed report by sample id via the read-only client (external lookup).

        The fetch is an external read (R9): it is recorded to audit when a sink is configured
        (R10). Bytes are canonicalized (sorted keys) so the stored artifact hashes reproducibly.
        """
        client = self._client or TriageClient(self._config, audit=self._audit)
        if self._audit is not None:
            self._audit.record(
                actor="qaif.sandbox",
                action="sandbox.report.fetch",
                target=sample_id,
                details=json.dumps(
                    {"evidence_id": evidence.evidence_id, "endpoint": "overview.json"}
                ),
            )
        overview = client.report(sample_id)
        raw = json.dumps(overview, sort_keys=True, separators=(",", ":")).encode("utf-8")
        return overview, raw

    # -- custody artifact (R2) -----------------------------------------------

    def _report_artifact(
        self, overview: dict[str, Any], raw: bytes, evidence: Evidence, workdir: Path
    ) -> Artifact:
        """Write the report-of-record into *workdir* and hash it (R2) as a reproducible Artifact."""
        sample_id = self._safe_sample_id(overview)
        workdir.mkdir(parents=True, exist_ok=True)
        path = workdir / f"triage_overview_{sample_id}.json"
        path.write_bytes(raw)
        digest = hashlib.sha256(raw).hexdigest()
        return Artifact(
            path=path,
            sha256=digest,
            evidence_id=evidence.evidence_id,
            attributes={
                "source": "triage",
                "report": "overview.json",
                "triage_sample_id": sample_id,
                "tier": "probabilistic",
            },
        )

    @staticmethod
    def _safe_sample_id(overview: dict[str, Any]) -> str:
        sample = overview.get("sample")
        if isinstance(sample, dict) and isinstance(sample.get("id"), str) and sample["id"].strip():
            return "".join(ch for ch in sample["id"].strip() if ch.isalnum() or ch in "-_")
        return "unknown"


def build_module() -> SandboxModule:
    """Zero-argument factory for registry discovery (entry point ``qaif.modules``)."""
    return SandboxModule(TriageConfig.from_env())
