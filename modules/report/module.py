"""``report.case`` — the case-report module: one source (the JSON) → two renderings (JSON + PDF).

The module reads a case (read-only) into a :class:`CaseData`, renders the canonical,
integrity-hashed report document, and derives the PDF FROM that document — so the two artifacts
share one data path and can never disagree. It recomputes no analysis and writes no case data; the
only integrity value it produces (the report hash) is a function of the case as it already stands.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from sqlalchemy.orm import Session

from .canonical import render_json, verify_report
from .models import (
    CaseData,
    CorrelationItem,
    ReportMeta,
    TimelineAmbiguity,
    TimelineEventItem,
)
from .pdf import render_pdf
from .reader import CaseReader
from .render import build_report

_MODULE_ID = "report.case"
_MODULE_VERSION = "1.0.0"


@dataclass(frozen=True)
class ReportArtifacts:
    """The rendered report in both forms plus its integrity hash.

    ``report`` is the canonical document (a dict). ``json_bytes`` is its canonical serialization —
    the record of record; ``pdf_bytes`` is derived from ``report`` alone. ``integrity_hash`` is the
    reproducible SHA-256 embedded in the document.
    """

    report: dict[str, Any]
    json_bytes: bytes
    pdf_bytes: bytes
    integrity_hash: str


def default_meta(
    generated_at: datetime,
    *,
    generated_at_original_tz: str = "UTC",
) -> ReportMeta:
    """Build report metadata, reading the QAIF version/commit from the environment (R7: env only).

    ``generated_at`` is an explicit input, never read from a clock inside the renderer, so a given
    case + metadata renders byte-identically.
    """
    return ReportMeta(
        generated_at=generated_at,
        generated_at_original_tz=generated_at_original_tz,
        qaif_version=os.environ.get("QAIF_VERSION", "unknown"),
        qaif_commit=os.environ.get("QAIF_COMMIT", "unknown"),
        module_id=_MODULE_ID,
        module_version=_MODULE_VERSION,
    )


class ReportCaseModule:
    """Generate a court-defensible case report (JSON + derived PDF). Read-only w.r.t. the case."""

    module_id: str = _MODULE_ID
    module_version: str = _MODULE_VERSION

    def __init__(self, reader: CaseReader) -> None:
        self._reader = reader

    @classmethod
    def from_session(cls, session: Session) -> ReportCaseModule:
        """Build a module bound to a database session (used through the read-only reader)."""
        return cls(CaseReader(session))

    def generate(
        self,
        case_id: int,
        meta: ReportMeta,
        *,
        timeline_events: tuple[TimelineEventItem, ...] = (),
        timeline_ambiguities: tuple[TimelineAmbiguity, ...] = (),
        timeline_summary: str | None = None,
        correlations: tuple[CorrelationItem, ...] = (),
    ) -> ReportArtifacts:
        """Read *case_id*, render the canonical report, and derive the PDF from it."""
        data = self._reader.read_case(
            case_id,
            timeline_events=timeline_events,
            timeline_ambiguities=timeline_ambiguities,
            timeline_summary=timeline_summary,
            correlations=correlations,
        )
        return self.render(data, meta)

    def render(self, data: CaseData, meta: ReportMeta) -> ReportArtifacts:
        """Render an assembled :class:`CaseData` (no database access) into both artifacts."""
        report = build_report(data, meta)
        return _artifacts(report)


def render_case_data(data: CaseData, meta: ReportMeta) -> ReportArtifacts:
    """Render a :class:`CaseData` to both artifacts without any database — the pure entry point."""
    return _artifacts(build_report(data, meta))


def _artifacts(report: dict[str, Any]) -> ReportArtifacts:
    ok, detail = verify_report(report)
    if not ok:  # pragma: no cover - defensive: build_report always attaches a valid hash
        raise AssertionError(f"freshly built report failed self-verification: {detail}")
    return ReportArtifacts(
        report=report,
        json_bytes=render_json(report),
        pdf_bytes=render_pdf(report),
        integrity_hash=report["integrity"]["hash"],
    )
