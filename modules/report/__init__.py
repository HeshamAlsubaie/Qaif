"""QAIF Layer 6 unit 6.1 — the case report generator (``report.case``).

One source of truth (the canonical JSON) → two renderings (that JSON + a PDF derived from it). The
report reads the case read-only, separates confirmed from probabilistic output (R4), makes every
claim cite evidence, keeps AI suggestions and timeline ambiguities honestly marked, and carries a
reproducible integrity hash so it is tamper-evident.
"""

from __future__ import annotations

from .canonical import compute_integrity_hash, render_json, verify_report
from .models import (
    AiSuggestionItem,
    AuditEntry,
    CaseData,
    CaseInfo,
    CorrelationItem,
    CustodyEntry,
    EntityItem,
    EvidenceItem,
    FindingItem,
    RelationshipItem,
    ReportMeta,
    TimelineAmbiguity,
    TimelineEventItem,
)
from .module import (
    ReportArtifacts,
    ReportCaseModule,
    default_meta,
    render_case_data,
)
from .pdf import document_lines, render_pdf
from .reader import CaseReader
from .render import build_report

__all__ = [
    "AiSuggestionItem",
    "AuditEntry",
    "CaseData",
    "CaseInfo",
    "CaseReader",
    "CorrelationItem",
    "CustodyEntry",
    "EntityItem",
    "EvidenceItem",
    "FindingItem",
    "RelationshipItem",
    "ReportArtifacts",
    "ReportCaseModule",
    "ReportMeta",
    "TimelineAmbiguity",
    "TimelineEventItem",
    "build_report",
    "compute_integrity_hash",
    "default_meta",
    "document_lines",
    "render_case_data",
    "render_json",
    "render_pdf",
    "verify_report",
]
