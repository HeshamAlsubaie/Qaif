"""Service layer: the DB-touching orchestration behind the routes (reads + the single write).

Reads reuse the report module's :class:`CaseReader` (SELECT-only assembly) and run the Layer-4
timeline read-only, so the API and the report can never disagree about the case. The one write —
:func:`review_suggestion` — records a human's R6 decision: it updates ONLY the suggestion's review
status (who/when) and writes ONE R10 audit row, touching nothing else. Everything here raises the
API's typed errors, which the app maps to clean HTTP status codes.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from typing import Any

from sqlalchemy.orm import Session

from core.audit.log import record_audit
from core.cases.models import Case
from core.db.models import AiSuggestion
from modules.correlation.timeline import (
    CorrelationTimelineModule,
    PostgresTimelineSource,
    TimelineConfig,
    TimelineResult,
)
from modules.report import CaseData, CaseReader, ReportCaseModule, default_meta
from modules.report.errors import CaseNotFoundError as ReportCaseNotFoundError

from .correlations import CorrelationSource, CorrelationView
from .errors import CaseNotFoundError, SuggestionNotFoundError
from .serialize import correlation_report_items, timeline_report_items

# The audit action recorded for every review decision (R10). Stable regardless of the decision;
# the decision itself is captured in the suggestion status and the audit details.
_REVIEW_ACTION = "ai_suggestion.review"

# Decision (request vocabulary) → suggestion status (the DB's CHECK vocabulary: accepted|rejected).
_DECISION_STATUS = {"approved": "accepted", "rejected": "rejected"}


def _ensure_case(session: Session, case_id: int) -> Case:
    case = session.get(Case, case_id)
    if case is None:
        raise CaseNotFoundError(f"case {case_id} does not exist")
    return case


def read_case_data(session: Session, case_id: int) -> CaseData:
    """Assemble the case via the SELECT-only :class:`CaseReader` (maps its not-found to ours)."""
    try:
        return CaseReader(session).read_case(case_id)
    except ReportCaseNotFoundError as exc:
        raise CaseNotFoundError(str(exc)) from exc


def read_timeline(session: Session, case_id: int) -> TimelineResult:
    """Reconcile the case's events read-only (raises if the case does not exist)."""
    _ensure_case(session, case_id)
    source = PostgresTimelineSource(session, TimelineConfig())
    return CorrelationTimelineModule(source, TimelineConfig()).reconcile_case(case_id)


def read_correlations(
    session: Session, case_id: int, source: CorrelationSource
) -> tuple[CorrelationView, ...]:
    """Read the case's 4.3 correlations from the injected source (raises if the case is unknown)."""
    _ensure_case(session, case_id)
    return source.read(case_id)


def read_report(
    session: Session,
    case_id: int,
    *,
    correlation_source: CorrelationSource,
    generated_at: datetime,
) -> dict[str, Any]:
    """Render the canonical 6.1 report (JSON) over the case + its Layer-4 timeline/correlations.

    Read-only: the report module reads via ``CaseReader`` and recomputes no analysis; the timeline
    is reconciled read-only and the correlations come from the injected (read-only) source.
    """
    _ensure_case(session, case_id)
    timeline_result = read_timeline(session, case_id)
    events, ambiguities, summary = timeline_report_items(timeline_result)
    correlations = correlation_report_items(correlation_source.read(case_id))
    module = ReportCaseModule.from_session(session)
    artifacts = module.generate(
        case_id,
        default_meta(generated_at),
        timeline_events=events,
        timeline_ambiguities=ambiguities,
        timeline_summary=summary,
        correlations=correlations,
    )
    return artifacts.report


@dataclass(frozen=True)
class ReviewOutcome:
    """The recorded result of a review decision (captured by value, safe after commit)."""

    suggestion_id: int
    case_id: int
    decision: str
    status: str
    reviewed_by: str
    reviewed_at: datetime
    changed: bool
    audit_recorded: bool


def review_suggestion(
    session: Session,
    *,
    case_id: int,
    suggestion_id: int,
    decision: str,
    approver: str,
    note: str | None,
    now: datetime,
) -> ReviewOutcome:
    """Record a human review decision on ONE suggestion — the API's only write (R6/R10).

    Updates ONLY that suggestion's ``status``/``reviewed_by``/``reviewed_at`` and writes ONE audit
    row (who, when, what decision, which suggestion). Idempotent: re-submitting the SAME decision by
    the SAME approver is a no-op (no write, no duplicate audit row); a different decision is applied
    and audited. It never promotes the suggestion's CONTENT into the case — a deliberate, separate
    action — it records the decision only.
    """
    target_status = _DECISION_STATUS[decision]
    suggestion = session.get(AiSuggestion, suggestion_id)
    if suggestion is None or suggestion.case_id != case_id:
        raise SuggestionNotFoundError(
            f"suggestion {suggestion_id} does not exist in case {case_id}"
        )

    already = suggestion.status == target_status and suggestion.reviewed_by == approver
    if already:
        # No state change → nothing to write, and no audit row (R10 records ACTIONS, not no-ops).
        assert suggestion.reviewed_at is not None  # a decided row always carries a review time
        return ReviewOutcome(
            suggestion_id=suggestion_id,
            case_id=case_id,
            decision=decision,
            status=suggestion.status,
            reviewed_by=approver,
            reviewed_at=suggestion.reviewed_at,
            changed=False,
            audit_recorded=False,
        )

    suggestion.status = target_status
    suggestion.reviewed_by = approver
    suggestion.reviewed_at = now
    details = f"decision={decision}"
    if note:
        details = f"{details}; note={note}"
    record_audit(
        session,
        actor=approver,
        action=_REVIEW_ACTION,
        target=f"ai_suggestion:{suggestion_id}",
        case_id=case_id,
        occurred_at=now,
        details=details,
    )
    session.commit()
    return ReviewOutcome(
        suggestion_id=suggestion_id,
        case_id=case_id,
        decision=decision,
        status=target_status,
        reviewed_by=approver,
        reviewed_at=now,
        changed=True,
        audit_recorded=True,
    )
