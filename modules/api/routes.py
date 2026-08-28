"""HTTP routes: nine SELECT-only reads + the ONE audited write (R6 suggestion review).

Handlers are deliberately thin — they resolve dependencies, call the service layer, and serialize.
Every read handler depends on the guarded read session (:func:`read_session_dependency`); ONLY the
review handler depends on the write session. Typed domain errors raised here (case/suggestion not
found, approver required) are mapped to clean status codes by the app's exception handlers, so no
handler constructs a 500.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session
from starlette.requests import Request

from . import serialize, service
from .config import ApiConfig
from .correlations import CorrelationSource
from .db import read_session_dependency, write_session_dependency
from .errors import ApproverRequiredError
from .schemas import (
    CaseSummaryResponse,
    CorrelationsResponse,
    EvidenceResponse,
    FindingsResponse,
    GraphResponse,
    HealthResponse,
    ReviewRequest,
    ReviewResponse,
    SuggestionsResponse,
    TimelineResponse,
)


def get_config(request: Request) -> ApiConfig:
    """The app's :class:`ApiConfig`, held on ``app.state``."""
    config: ApiConfig = request.app.state.config
    return config


def get_correlation_source(request: Request) -> CorrelationSource:
    """The app's read-only correlation source, held on ``app.state``."""
    source: CorrelationSource = request.app.state.correlation_source
    return source


def _resolve_approver(request_approver: str | None, config: ApiConfig) -> str:
    """The R6 approver identity: the request's value, else the configured fallback, else 422.

    Isolating this is the point: when real auth lands, only this resolution changes (to the
    authenticated session) — the recorded audit data and the data model stay identical.
    """
    approver = (request_approver or "").strip() or config.approver_identity
    if not approver:
        raise ApproverRequiredError(
            "no approver supplied and no API_APPROVER_IDENTITY configured — a review must be "
            "attributable to a human (R6/R10)"
        )
    return approver


router = APIRouter()


@router.get("/healthz", response_model=HealthResponse, tags=["health"])
def healthz() -> HealthResponse:
    """Liveness — no database access."""
    return HealthResponse()


@router.get("/cases/{case_id}", response_model=CaseSummaryResponse, tags=["case"])
def get_case(
    case_id: int, session: Session = Depends(read_session_dependency)
) -> CaseSummaryResponse:
    """Case header + per-section counts."""
    return serialize.case_summary(service.read_case_data(session, case_id))


@router.get("/cases/{case_id}/graph", response_model=GraphResponse, tags=["case"])
def get_graph(case_id: int, session: Session = Depends(read_session_dependency)) -> GraphResponse:
    """Nodes + edges, EACH carrying its tier (confirmed|probabilistic) for R4 rendering."""
    return serialize.graph(service.read_case_data(session, case_id))


@router.get("/cases/{case_id}/timeline", response_model=TimelineResponse, tags=["case"])
def get_timeline(
    case_id: int, session: Session = Depends(read_session_dependency)
) -> TimelineResponse:
    """Reconciled events with their timing-ambiguity findings kept intact."""
    return serialize.timeline(service.read_timeline(session, case_id))


@router.get("/cases/{case_id}/evidence", response_model=EvidenceResponse, tags=["case"])
def get_evidence(
    case_id: int, session: Session = Depends(read_session_dependency)
) -> EvidenceResponse:
    """Evidence manifest: SHA-256 (R2) + ordered, verified custody chain (R3)."""
    return serialize.evidence(service.read_case_data(session, case_id))


@router.get("/cases/{case_id}/findings", response_model=FindingsResponse, tags=["case"])
def get_findings(
    case_id: int, session: Session = Depends(read_session_dependency)
) -> FindingsResponse:
    """Findings SEPARATED by tier: confirmed vs probabilistic in distinct lists (R4)."""
    return serialize.findings(service.read_case_data(session, case_id))


@router.get("/cases/{case_id}/correlations", response_model=CorrelationsResponse, tags=["case"])
def get_correlations(
    case_id: int,
    session: Session = Depends(read_session_dependency),
    source: CorrelationSource = Depends(get_correlation_source),
) -> CorrelationsResponse:
    """4.3 correlations — probabilistic only, with convergence confidence + signals."""
    views = service.read_correlations(session, case_id, source)
    return serialize.correlations(case_id, views, source.description)


@router.get("/cases/{case_id}/suggestions", response_model=SuggestionsResponse, tags=["case"])
def get_suggestions(
    case_id: int, session: Session = Depends(read_session_dependency)
) -> SuggestionsResponse:
    """AI suggestions — their own resource, flagged AI-generated/unverified/awaiting-review (R6)."""
    return serialize.suggestions(service.read_case_data(session, case_id))


@router.get("/cases/{case_id}/report", tags=["case"])
def get_report(
    case_id: int,
    session: Session = Depends(read_session_dependency),
    source: CorrelationSource = Depends(get_correlation_source),
) -> dict[str, Any]:
    """The canonical 6.1 report (JSON), including its reproducible integrity hash. Read-only."""
    return service.read_report(
        session,
        case_id,
        correlation_source=source,
        generated_at=datetime.now(UTC),
    )


@router.post(
    "/cases/{case_id}/suggestions/{suggestion_id}/review",
    response_model=ReviewResponse,
    tags=["review"],
)
def review_suggestion(
    case_id: int,
    suggestion_id: int,
    body: ReviewRequest,
    session: Session = Depends(write_session_dependency),
    config: ApiConfig = Depends(get_config),
) -> ReviewResponse:
    """THE ONE WRITE: record a human's approve/reject decision on one suggestion (R6/R10).

    Writes ONLY the suggestion's review status (who/when) and one audit row — never evidence,
    custody, the graph, findings, or the timeline. Idempotent on a repeated identical decision.
    """
    approver = _resolve_approver(body.approver, config)
    outcome = service.review_suggestion(
        session,
        case_id=case_id,
        suggestion_id=suggestion_id,
        decision=body.decision,
        approver=approver,
        note=body.note,
        now=datetime.now(UTC),
    )
    return ReviewResponse(
        suggestion_id=outcome.suggestion_id,
        case_id=outcome.case_id,
        decision=outcome.decision,  # type: ignore[arg-type]
        status=outcome.status,
        reviewed_by=outcome.reviewed_by,
        reviewed_at=outcome.reviewed_at,
        changed=outcome.changed,
        audit_recorded=outcome.audit_recorded,
    )
