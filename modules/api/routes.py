"""HTTP routes: SELECT-only reads (ten case reads + cross-case ``/search``), one marked read-only
external query (``/lookup``), and the ONE audited write (R6 suggestion review).

Handlers are deliberately thin — they resolve dependencies, call the service layer, and serialize.
Every case-read and the search handler depend on the guarded read session
(:func:`read_session_dependency`); ONLY the review and promote handlers depend on the write session.
Typed domain errors raised here (case/suggestion not found, approver required, promoter required)
are mapped to clean status codes by the app's exception handlers, so no handler constructs a 500.
"""

from __future__ import annotations

import hashlib
import logging
from datetime import UTC, datetime
from typing import Any

from fastapi import APIRouter, Depends, File, Header, Query, UploadFile
from sqlalchemy.orm import Session
from starlette.requests import Request
from starlette.responses import Response

from modules.ingestion.sandbox import (
    PublicExposureRefused,
    ReportNotAvailableError,
    SampleNotFoundError,
    TriageClient,
    TriageConfig,
    TriageError,
)
from modules.ingestion.wazuh import WazuhConfig, WazuhModule
from modules.lookup.dispatcher import IocLookupDispatcher

from . import serialize, service
from .config import ApiConfig
from .correlations import CorrelationSource
from .db import read_session_dependency, write_session_dependency
from .errors import (
    ActorRequiredError,
    ApproverRequiredError,
    ForbiddenRoleError,
    OpenerRequiredError,
    PromoterRequiredError,
    SandboxRefusedError,
    SandboxSampleNotFoundError,
    SandboxUnavailableError,
)
from .inventory import READ_ONLY_QUERY_EXTRA
from .schemas import (
    AddToCaseCustodyEntry,
    AddToCaseRequest,
    AddToCaseResponse,
    AssistantResponse,
    CaseSummaryResponse,
    CorrelationsResponse,
    CryptoTraceResponse,
    EvidenceResponse,
    FindingsResponse,
    GraphResponse,
    HealthResponse,
    LookupRequest,
    LookupResponse,
    MatchResponse,
    OpenCaseCustodyOrigin,
    OpenCaseRequest,
    OpenCaseResponse,
    PromoteRequest,
    PromoteResponse,
    ReviewRequest,
    ReviewResponse,
    SandboxReportResponse,
    SandboxSubmitResponse,
    SearchResponse,
    SuggestionsResponse,
    TimelineResponse,
    WazuhAlert,
    WazuhAlertsResponse,
)

# The Triage status that means "analysis complete, a report exists" (triage sample_statuses). The
# public report route fetches the overview.json only once a sample reaches this status.
_STATUS_REPORTED = "reported"
# The ack status returned right after a successful submit: the sample was accepted and is queued for
# analysis. The caller then polls the report route for Triage's real, evolving status.
_SANDBOX_SUBMITTED_STATUS = "pending"

# Audit stream for the PUBLIC sandbox path (R10). This path touches NO case DB, so its external
# public actions are recorded to the application audit log — not the case audit table, which is
# reserved for case/custody state changes.
_SANDBOX_AUDIT_LOG = logging.getLogger("qaif.sandbox.audit")


class _LoggingAuditSink:
    """R10 audit sink for the PUBLIC, no-custody sandbox path.

    The Triage client refuses to submit at all without an audit sink (auditing is not optional). On
    the public landing path there is no case/DB transaction to attach a case-audit row to, so every
    submit — allowed or refused — is recorded to the application audit log stream instead. It
    records only what the client passes (actor/action/target/decision details); it writes NOTHING
    to any database, so it cannot create case, custody, or evidence state.
    """

    def record(
        self,
        *,
        actor: str,
        action: str,
        target: str,
        case_id: int | None = None,
        details: str | None = None,
    ) -> None:
        _SANDBOX_AUDIT_LOG.info(
            "sandbox audit: actor=%s action=%s target=%s case_id=%s details=%s",
            actor,
            action,
            target,
            case_id,
            details,
        )


def get_config(request: Request) -> ApiConfig:
    """The app's :class:`ApiConfig`, held on ``app.state``."""
    config: ApiConfig = request.app.state.config
    return config


def get_correlation_source(request: Request) -> CorrelationSource:
    """The app's read-only correlation source, held on ``app.state``."""
    source: CorrelationSource = request.app.state.correlation_source
    return source


def get_lookup_dispatcher(request: Request) -> IocLookupDispatcher:
    """The case-independent IOC lookup dispatcher, held on ``app.state``.

    Tests inject a dispatcher (via ``create_app(lookup_dispatcher=...)``). In a real deployment
    none is injected, so the first ``/lookup`` request lazily builds one from the environment
    (:meth:`IocLookupDispatcher.from_env`, R7 keys) and caches it on ``app.state`` for reuse. The
    dispatcher owns NO database, case, or custody state — it only fans out to external sources.
    """
    dispatcher: IocLookupDispatcher | None = request.app.state.lookup_dispatcher
    if dispatcher is None:
        dispatcher = IocLookupDispatcher.from_env()
        request.app.state.lookup_dispatcher = dispatcher
    return dispatcher


def get_wazuh_module(request: Request) -> WazuhModule:
    """The read-only Wazuh alert feed, held on ``app.state``.

    Tests inject one (via ``create_app(wazuh_module=...)``). In a real deployment none is injected,
    so the first ``/wazuh/alerts`` request lazily builds one from the environment
    (:meth:`WazuhConfig.from_env`, R7) and caches it on ``app.state``. The module owns NO database,
    case, or custody state — it only READS alerts FROM the Wazuh Indexer (never writes to Wazuh) and
    degrades to a dormant/unavailable feed when the source is unconfigured/unreachable.
    """
    module: WazuhModule | None = request.app.state.wazuh_module
    if module is None:
        module = WazuhModule(WazuhConfig.from_env())
        request.app.state.wazuh_module = module
    return module


def get_sandbox_client(request: Request) -> TriageClient:
    """The Triage client for the PUBLIC free-analysis path, held on ``app.state``.

    Tests inject one (via ``create_app(sandbox_client=...)``). In a real deployment none is
    injected, so the first ``/sandbox/*`` request lazily builds one from the environment
    (:meth:`TriageConfig.from_env`, R7 base URL + key) and caches it on ``app.state``. It is wired
    with a logging audit sink (:class:`_LoggingAuditSink`) so every public submit is recorded (R10)
    without touching the case DB. The client owns NO database, case, or custody state — it only
    reaches OUTBOUND to Triage; a public submission can never become QAIF evidence through it.
    """
    client: TriageClient | None = request.app.state.sandbox_client
    if client is None:
        client = TriageClient(TriageConfig.from_env(), audit=_LoggingAuditSink())
        request.app.state.sandbox_client = client
    return client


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


def _resolve_promoter(
    request_promoter: str | None, header_actor: str | None, config: ApiConfig
) -> str:
    """The R10 promoter identity: the investigator who opens a case from their own investigation.

    This is NOT the R6 AI-review approver — promotion approves no AI claim, it opens a case — so it
    is resolved from its OWN sources and never touches ``API_APPROVER_IDENTITY``.

    Resolution order, most authoritative first:

    1. IAM SEAM — when auth is wired, the promoter IS the authenticated principal (the request's
       verified session/JWT subject), resolved here and the request/header stand-ins ignored.
       Until then there is no authenticated user, so we fall through.
    2. The explicit request stand-in: the body's ``promoter`` field, else the ``x-qaif-actor``
       header. This is how a caller attributes the promotion TODAY, before auth exists.
    3. The server's configured promoter default (``API_PROMOTER_IDENTITY``) — a single-operator
       deployment convenience so promotion stays attributable without per-request wiring.

    A promotion MUST be attributable to a human (R10); if none of the above yields an identity this
    raises a promote-specific 422 — never the approver error, and it does NOT depend on the
    AI-review approver knob being set.
    """
    promoter = _resolve_investigator_identity(request_promoter, header_actor, config)
    if not promoter:
        raise PromoterRequiredError(
            "a case promotion must be attributable to an investigator (R10) — supply a promoter "
            "(the 'promoter' field or 'x-qaif-actor' header), or configure API_PROMOTER_IDENTITY"
        )
    return promoter


def _resolve_investigator_identity(
    request_value: str | None, header_actor: str | None, config: ApiConfig
) -> str | None:
    """The shared investigator-identity resolution behind :func:`_resolve_promoter` and
    :func:`_resolve_opener` — the explicit request stand-in (a body field, else the ``x-qaif-actor``
    header), else the server's configured identity (``API_PROMOTER_IDENTITY``). Returns ``None``
    when nothing resolves, so each caller raises its OWN typed 'unattributable' error with its own
    message.

    IAM SEAM: when auth is wired, the identity IS the authenticated principal (the request's
    verified session/JWT subject), resolved here and the request/header stand-ins ignored. Until
    then there is no authenticated user, so we fall through to the stand-ins.
    """
    # IAM seam: `return <authenticated principal from request>` goes here once auth lands.
    return (request_value or "").strip() or (header_actor or "").strip() or config.promoter_identity


def _resolve_opener(request_opener: str | None, header_actor: str | None, config: ApiConfig) -> str:
    """The R10 opener identity: the investigator who OPENS a case (``POST /cases``).

    Resolved identically to the promoter (:func:`_resolve_investigator_identity`) — the opener is
    just as much 'the investigator, their own identity' — but with its OWN error: a case cannot be
    opened anonymously, so an unresolvable opener is a clean, open-case-specific 422.
    """
    opener = _resolve_investigator_identity(request_opener, header_actor, config)
    if not opener:
        raise OpenerRequiredError(
            "a case cannot be opened anonymously — it must be attributable to an investigator "
            "(R10) — supply an opener (the 'opener' field or 'x-qaif-actor' header), or configure "
            "API_PROMOTER_IDENTITY"
        )
    return opener


def _resolve_actor(request_actor: str | None, header_actor: str | None, config: ApiConfig) -> str:
    """The R10 collector identity: the investigator who ADDS a finding to a case (``POST
    /cases/{case_id}/evidence``).

    Resolved identically to the promoter (:func:`_resolve_investigator_identity`) — the collector is
    the investigator, their own identity — with its OWN error: collecting evidence into a case
    cannot be anonymous, so an unresolvable actor is a clean, add-to-case-specific 422.
    """
    actor = _resolve_investigator_identity(request_actor, header_actor, config)
    if not actor:
        raise ActorRequiredError(
            "collecting evidence into a case cannot be anonymous — it must be attributable to an "
            "investigator (R10) — supply an actor (the 'actor' field or 'x-qaif-actor' header), or "
            "configure API_PROMOTER_IDENTITY"
        )
    return actor


# The two access roles. Viewer is read-only (all reads, no writes); Investigator additionally holds
# the two write routes (R6 review, promote). Values are the canonical spellings recorded in audit.
VIEWER = "Viewer"
INVESTIGATOR = "Investigator"
_ROLES_BY_KEY = {VIEWER.lower(): VIEWER, INVESTIGATOR.lower(): INVESTIGATOR}


def _resolve_role(request_role_header: str | None, config: ApiConfig) -> str:
    """The caller's access role — ``Viewer`` (read-only) or ``Investigator`` (may write).

    Mirrors :func:`_resolve_promoter`: role is conceptually a property of the authenticated
    principal, with a header stand-in NOW and a seam for real auth later. Resolution order:

    1. IAM SEAM — when auth is wired, the role IS the authenticated principal's role (from their
       verified session/JWT claims), resolved here and the header stand-in ignored. Until then there
       is no authenticated user, so we fall through.
    2. The explicit stand-in NOW: the ``x-qaif-role`` header (``Viewer``|``Investigator``,
       case-insensitive).
    3. The server's configured default (``API_DEFAULT_ROLE``), used only when no header is present.

    FAILS CLOSED to ``Viewer`` (least privilege): a missing, empty, or UNRECOGNIZED value yields
    ``Viewer``, never ``Investigator``. So a garbage role can never accidentally grant write
    access — the worst a malformed request gets is read-only. This function NEVER raises: reads
    must work for everyone; the write gate (:func:`require_investigator`) is where a Viewer is
    refused.
    """
    # 1. IAM seam: `role = <authenticated principal's role>` goes here once auth lands.
    raw = (request_role_header or "").strip() or (config.default_role or "").strip()
    return _ROLES_BY_KEY.get(raw.lower(), VIEWER)


def require_investigator(role: str) -> None:
    """Gate a write route: raise a clean 403 unless *role* is ``Investigator``.

    The backend is the REAL guarantee — the UI will also hide write actions from Viewers, but this
    check enforces regardless of UI. Raised BEFORE any state change, so a refused write leaves no
    evidence, custody, or audit row behind.
    """
    if role != INVESTIGATOR:
        raise ForbiddenRoleError("this action requires the Investigator role")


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


@router.post("/cases/{case_id}/evidence", response_model=AddToCaseResponse, tags=["case"])
def add_to_case(
    case_id: int,
    body: AddToCaseRequest,
    session: Session = Depends(write_session_dependency),
    config: ApiConfig = Depends(get_config),
    x_qaif_actor: str | None = Header(default=None),
    x_qaif_role: str | None = Header(default=None),
) -> AddToCaseResponse:
    """THE FOURTH WRITE: add ONE finding to an EXISTING opened case (R10). "Looking != collecting;
    adding = collecting" — inside a case, the investigator deliberately seals a SINGLE
    external-source result as intel-snapshot evidence under the case's chain of custody.

    Same-path sibling of the GET manifest above: GET lists a case's evidence, POST adds to it. A
    GENUINE write (write-scoped session, no read-only marker) whose INTERNALS REUSE promote's proven
    sealing (:func:`service.add_finding_to_case` → the shared ``_seal_snapshot_into_case``): a
    probabilistic entity + intel-snapshot Evidence + ONE ACQUIRED custody entry + a probabilistic
    finding, all in ONE transaction (atomic — any failure rolls everything back), idempotent by
    (case, sha256). GRANULARITY: one finding per call = one ACQUIRED custody event, no batch.

    DISTINCT from promote (out-of-case → creates/seeds a case): this collects INTO a case already
    opened, so the case MUST exist (404 if not). Investigator-only: a Viewer is refused with a 403
    BEFORE any write (see :func:`require_investigator`) — nothing is written. The actor is the
    INVESTIGATOR collecting it — their OWN identity (:func:`_resolve_actor`), never anonymous; it is
    the ACQUIRED custody actor, while the audit records that identity ANNOTATED with the role.
    """
    role = _resolve_role(x_qaif_role, config)
    require_investigator(role)
    actor = _resolve_actor(body.actor, x_qaif_actor, config)
    outcome = service.add_finding_to_case(
        session,
        case_id=case_id,
        indicator=body.indicator,
        detected_type=body.detected_type,
        lookup_result=body.lookup_result.model_dump(mode="json"),
        lookup_performed_at=body.lookup_performed_at,
        actor=actor,
        role=role,
        now=datetime.now(UTC),
    )
    return AddToCaseResponse(
        case_id=outcome.case_id,
        evidence_id=outcome.evidence_id,
        entity_id=outcome.entity_id,
        sha256=outcome.sha256,
        finding_ids=list(outcome.finding_ids),
        custody_entry=AddToCaseCustodyEntry(
            custody_entry_id=outcome.custody_entry_id,
            action=outcome.custody_action,
            actor=outcome.custody_actor,
            recorded_at=outcome.custody_recorded_at,
            prev_hash=outcome.custody_prev_hash,
            entry_hash=outcome.custody_entry_hash,
        ),
    )


@router.get("/cases/{case_id}/findings", response_model=FindingsResponse, tags=["case"])
def get_findings(
    case_id: int, session: Session = Depends(read_session_dependency)
) -> FindingsResponse:
    """Findings SEPARATED by tier: confirmed vs probabilistic in distinct lists (R4)."""
    return serialize.findings(service.read_case_data(session, case_id))


@router.get("/cases/{case_id}/crypto", response_model=CryptoTraceResponse, tags=["case"])
def get_crypto_trace(
    case_id: int, session: Session = Depends(read_session_dependency)
) -> CryptoTraceResponse:
    """The case's stored crypto funds-flow trace, shaped for a legible view of a DENSE trace.

    Origin (OFAC seed wallet + sanction provenance), traced wallets (each with hop distance +
    confidence so the view can rank/tier), the FUNDED transactions (source→target, amount, txid,
    UTC + tz, hop), aggregate counts (so the view headlines "→ N addresses across M hops, K branches
    truncated" instead of a hairball), and the findings (trace summary + truncation notes). All
    probabilistic (R4). A case with no stored trace returns a clean empty structure, never a 500.

    A GET read — SELECT-only, writes nothing, and (verb-classified by ``inventory``) does not count
    toward the single-write-route budget, so the API still has EXACTLY ONE write (the R6 review).
    """
    return serialize.crypto_trace(service.read_crypto_trace(session, case_id))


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


@router.get("/cases/{case_id}/assistant", response_model=AssistantResponse, tags=["case"])
def get_assistant(
    case_id: int,
    q: str = Query(..., description="the investigator's question about this case"),
    history: str | None = Query(
        default=None, description="optional JSON array of prior {role, content} turns"
    ),
    session: Session = Depends(read_session_dependency),
) -> AssistantResponse:
    """The Shadow Assistant — a READ-ONLY, case-scoped advisory chat (a GET, NOT a write).

    It READS the case (SELECT-only ``CaseReader``) and calls the wired LLM as an EXTERNAL READ to
    answer the investigator's question. It writes NOTHING to the case, custody, or DB and calls NO
    write route — so it is not one of the four intentional writes and the write inventory is
    unchanged. It is deliberately OUTSIDE the R10 audit surface (like search / the board): a working
    session, not case state. R4 is enforced in the system prompt (grounded fact vs inference).
    OPSEC (R9): only a structural summary is sent to the model, and ``AGENT_LOCAL_ONLY`` keeps a
    sensitive case on-machine. When the model is unconfigured/unreachable the answer degrades to a
    clean ``status='unavailable'`` — never a 500, never a fabricated fact.
    """
    result = service.answer_assistant(session, case_id, question=q, history=history)
    return AssistantResponse(
        case_id=case_id,
        status=result.status,
        answer=result.answer,
        provider=result.provider,
        model=result.model,
        grounded=result.grounded,
        disclaimer=result.disclaimer,
    )


@router.get("/cases/{case_id}/report", tags=["case"], response_model=None)
def get_report(
    case_id: int,
    request: Request,
    format: str | None = Query(default=None, description="'pdf' to download the PDF exhibit"),
    session: Session = Depends(read_session_dependency),
    source: CorrelationSource = Depends(get_correlation_source),
) -> dict[str, Any] | Response:
    """The canonical 6.1 report — JSON by default, or the PDF exhibit. Read-only (a GET).

    Content negotiation: returns ``application/pdf`` when ``?format=pdf`` or an
    ``Accept: application/pdf`` header is sent; otherwise the canonical JSON (unchanged for existing
    consumers). Both derive from the SAME read-only build, so they cannot disagree.

    NOT R10-audited BY DESIGN. This is a read (GET): it mutates no case, custody, or DB row — the
    report module reads via the SELECT-only ``CaseReader`` and recomputes nothing. Its provenance is
    the generation timestamp embedded IN the artifact (and, for the PDF, the deterministic content
    integrity hash carried inside it plus the delivered-file SHA-256 stamped on the response). There
    is no state change to audit; adding an audit row here would itself be a write and is refused, so
    the write-route inventory is unchanged — this stays a read, never one of the four writes.
    """
    generated_at = datetime.now(UTC)
    wants_pdf = (format or "").lower() == "pdf" or "application/pdf" in request.headers.get(
        "accept", ""
    )
    if not wants_pdf:
        return service.read_report(
            session, case_id, correlation_source=source, generated_at=generated_at
        )

    artifacts = service.read_report_pdf(
        session, case_id, correlation_source=source, generated_at=generated_at
    )
    pdf_bytes = artifacts.pdf_bytes
    case_number = artifacts.report["report"]["case"]["case_number"]
    # Filename: QAIF-{case_number}_report_{UTC}.pdf (colon-free UTC stamp, filesystem-safe).
    stamp = generated_at.strftime("%Y-%m-%dT%H-%MZ")
    filename = f"QAIF-{case_number}_report_{stamp}.pdf"
    file_sha256 = hashlib.sha256(pdf_bytes).hexdigest()
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={
            "Content-Disposition": f'attachment; filename="{filename}"',
            # R2: the delivered exhibit's own SHA-256 (a file cannot embed its own hash; the
            # deterministic content-integrity hash is carried INSIDE the PDF as the self-anchor).
            "X-QAIF-Report-SHA256": file_sha256,
            "X-QAIF-Report-Integrity": artifacts.integrity_hash,
            # Let the browser download flow read the custom headers.
            "Access-Control-Expose-Headers": (
                "Content-Disposition, X-QAIF-Report-SHA256, X-QAIF-Report-Integrity"
            ),
        },
    )


@router.post("/cases", response_model=OpenCaseResponse, tags=["case"])
def open_case(
    body: OpenCaseRequest,
    session: Session = Depends(write_session_dependency),
    config: ApiConfig = Depends(get_config),
    x_qaif_actor: str | None = Header(default=None),
    x_qaif_role: str | None = Header(default=None),
) -> OpenCaseResponse:
    """THE THIRD WRITE: open an EMPTY, attributed case container (R8/R10). The deliberate boundary
    where investigation-under-custody begins.

    A GENUINE write (write-scoped session, no read-only marker). DISTINCT from promote: promote
    seals external lookup results as intel-snapshot evidence; this creates an empty container for
    investigation about to happen — no entities, no evidence, no findings. It writes exactly a case
    row, ONE case-genesis custody entry (who/when/why, hash-linked via ``append_custody_entry``),
    and one R10 audit row, all in ONE transaction (see :func:`service.open_case`) — atomic, so a
    failed custody append or audit rolls the whole thing back and no orphan case persists.

    Investigator-only: a Viewer is refused with a 403 BEFORE any write (see
    :func:`require_investigator`) — nothing is created. ``reason`` is MANDATORY (R10): a case
    opened with no rationale is a forensic gap. The opener is the INVESTIGATOR opening the case —
    their OWN identity (:func:`_resolve_opener`), never anonymous; it is the case's ``opened_by``
    and the genesis custody actor, while the audit records that identity ANNOTATED with the role.
    """
    role = _resolve_role(x_qaif_role, config)
    require_investigator(role)
    opener = _resolve_opener(body.opener, x_qaif_actor, config)
    outcome = service.open_case(
        session,
        title=body.title,
        reason=body.reason,
        opener=opener,
        role=role,
        now=datetime.now(UTC),
    )
    return OpenCaseResponse(
        case_id=outcome.case_id,
        title=outcome.title,
        opened_by=outcome.opened_by,
        opened_at=outcome.opened_at,
        reason=outcome.reason,
        custody_origin=OpenCaseCustodyOrigin(
            custody_entry_id=outcome.custody_entry_id,
            action=outcome.custody_action,
            actor=outcome.custody_actor,
            recorded_at=outcome.custody_recorded_at,
            details=outcome.custody_details,
            prev_hash=outcome.custody_prev_hash,
            entry_hash=outcome.custody_entry_hash,
        ),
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
    x_qaif_role: str | None = Header(default=None),
) -> ReviewResponse:
    """THE ONE WRITE: record a human's approve/reject decision on one suggestion (R6/R10).

    Writes ONLY the suggestion's review status (who/when) and one audit row — never evidence,
    custody, the graph, findings, or the timeline. Idempotent on a repeated identical decision.

    Investigator-only: a Viewer is refused with a 403 BEFORE any write (see
    :func:`require_investigator`). The resolved role is recorded alongside the approver in the R10
    audit attribution.
    """
    role = _resolve_role(x_qaif_role, config)
    require_investigator(role)
    approver = _resolve_approver(body.approver, config)
    outcome = service.review_suggestion(
        session,
        case_id=case_id,
        suggestion_id=suggestion_id,
        decision=body.decision,
        approver=approver,
        role=role,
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


@router.post("/cases/promote", response_model=PromoteResponse, tags=["promote"])
def promote_to_case(
    body: PromoteRequest,
    session: Session = Depends(write_session_dependency),
    config: ApiConfig = Depends(get_config),
    x_qaif_actor: str | None = Header(default=None),
    x_qaif_role: str | None = Header(default=None),
) -> PromoteResponse:
    """THE SECOND WRITE: promote an IOC lookup into a case, under chain of custody (R2/R3/R4/R10).

    A GENUINE write — it creates/augments a case, an ``intel-snapshot`` Evidence, its ACQUIRED
    custody origin, the indicator entity, and probabilistic lead findings, then one R10 audit row.
    It does NOT set the read-only-query marker (unlike ``/lookup``): it truly mutates QAIF state, so
    it counts as a real write. Uses the write-scoped session (rolls back on any error).

    ATOMIC: the whole promotion is ONE transaction (see :func:`service.promote_ioc`) — all steps
    succeed and commit, or ANY failure rolls everything back. Custody BEGINS here (casual lookups
    carry none); the indicator and findings are PROBABILISTIC leads (R4), never confirmed by
    promotion. A ``new`` target opens a case; an ``existing`` target that is unknown is a 404; an
    indicator with no canonical entity type is a 400.

    The promoter is the INVESTIGATOR opening the case — their OWN identity
    (:func:`_resolve_promoter` from auth/request/config), NOT the R6 AI-review approver. It becomes
    the case's ``opened_by``, the ACQUIRED custody actor, and the R10 audit actor (all set in
    :func:`service.promote_ioc`). A promotion with no resolvable promoter is a clean 422,
    independent of the approver knob.

    Investigator-only: a Viewer is refused with a 403 BEFORE any write (see
    :func:`require_investigator`) — no case, evidence, custody, or audit row is created. The
    resolved role is recorded alongside the promoter in the R10 audit attribution.
    """
    role = _resolve_role(x_qaif_role, config)
    require_investigator(role)
    promoter = _resolve_promoter(body.promoter, x_qaif_actor, config)
    target = body.target
    if target.mode == "existing":
        mode, new_title, existing_case_id = "existing", None, target.case_id
    else:
        mode, new_title, existing_case_id = "new", target.title, None

    outcome = service.promote_ioc(
        session,
        indicator=body.indicator,
        detected_type=body.detected_type,
        lookup_results=[r.model_dump(mode="json") for r in body.lookup_results],
        lookup_performed_at=body.lookup_performed_at,
        mode=mode,
        new_title=new_title,
        existing_case_id=existing_case_id,
        promoter=promoter,
        role=role,
        now=datetime.now(UTC),
    )
    return PromoteResponse(
        case_id=outcome.case_id,
        created=outcome.created,
        entity_id=outcome.entity_id,
        evidence_id=outcome.evidence_id,
        sha256=outcome.sha256,
        finding_count=outcome.finding_count,
    )


@router.post(
    "/lookup",
    response_model=LookupResponse,
    tags=["lookup"],
    # NOT a write route. This POST mutates NO QAIF state — it queries external intel sources and
    # returns their claims. The marker reclassifies it as a read/query for the single-write-route
    # guard (see modules.api.inventory), so the API still has EXACTLY ONE write (the R6 review).
    openapi_extra={READ_ONLY_QUERY_EXTRA: True},
)
def lookup_indicator(
    body: LookupRequest,
    dispatcher: IocLookupDispatcher = Depends(get_lookup_dispatcher),
) -> LookupResponse:
    """Case-independent IOC intel lookup — the ONE route that reaches OUTBOUND to third parties.

    Unlike every case-read route (which only SELECTs from the QAIF database), this endpoint calls
    external third-party APIs (reputation / OSINT / blockchain explorers) and returns their claims.
    It is case-INDEPENDENT and writes NOTHING to QAIF: no case, no custody, no database row — it
    only queries and reports. Every per-source result is stamped as an EXTERNAL-SOURCE CLAIM
    (``tier=external-source-claim``, ``confirmed=false``), never confirmed evidence (R4-style tier
    honesty at the lookup layer).

    READ-ONLY intel only (R9): the dispatcher constructs ONLY read lookups — it has no Triage
    submit/detonation path and never uploads a sample. This route is indicator lookup, never
    sample submission. A malformed or unrecognized indicator returns ``recognized=false`` with an
    explanatory ``note`` and no sources queried — a clean 200, never a 500 or a wrong-type guess.
    """
    result = dispatcher.lookup(body.indicator, type_override=body.type_override)
    return LookupResponse.model_validate(result.to_dict())


@router.get("/search", response_model=SearchResponse, tags=["search"])
def search_cases(
    q: str = Query(min_length=2, max_length=256, description="Literal substring to search for."),
    limit: int = Query(default=50, ge=1, le=200, description="Max hits PER group."),
    case_id: int | None = Query(default=None, description="Optional: narrow to a single case."),
    session: Session = Depends(read_session_dependency),
) -> SearchResponse:
    """Cross-case, SELECT-only search over case data — confirmed/probabilistic findings kept apart.

    A GET read (so it does NOT count toward the single-write-route budget — verb-classified by
    ``inventory``, no opt-out needed). Matching is case-insensitive LITERAL substring across case,
    evidence, entity, and BOTH finding tables; a literal ``%`` matches only ``%`` (metacharacters
    are escaped), never everything. Confirmed and probabilistic findings are returned in DISTINCT
    lists (R4); ``ai_suggestions`` are excluded (they stay in their own R6 resource). Every row
    carries UTC + its original-tz companion (R8). Optional ``case_id`` narrows to one case.

    DECISION — log exposure: because this is a GET, the search term ``q`` appears in server access
    logs, proxy logs, and browser history (unlike a POST body). This is ACCEPTED at the current lab
    scale as a deployment consideration; a hardened deployment that treats search terms as sensitive
    should scrub query strings from access logs (or switch this route to a marked read-only POST).

    DECISION — not audited (R10): this endpoint writes NOTHING and is deliberately NOT audited. R10
    records state-CHANGING actions, and a read changes no state; moreover, writing an audit row per
    search would itself be a write and would break the API's single-write-route invariant. If
    insider-threat "who searched for what" logging is ever required, that is a separate access-log
    concern — NOT an R10 forensic-integrity record — and must not be added here.
    """
    result = service.search_cases(session, q, limit=limit, case_id=case_id)
    return serialize.search(result)


@router.get(
    "/match",
    response_model=MatchResponse,
    tags=["search"],
    # A pure SELECT-only read. A GET is already non-write (verb-classified by ``inventory``), but
    # the marker states the read-only-query intent EXPLICITLY (mirroring ``/lookup``), so the
    # single-write-route guard is unambiguous: this route can never be miscounted as a write.
    openapi_extra={READ_ONLY_QUERY_EXTRA: True},
)
def match_indicator(
    indicator: str = Query(
        min_length=1, max_length=512, description="The indicator to match EXACTLY (normalized)."
    ),
    session: Session = Depends(read_session_dependency),
) -> MatchResponse:
    """Cross-case EXACT match — every case whose entities contain this indicator by normalized-value
    equality. The 'have we seen this before?' foundation of the search-first reframe.

    EXACT normalized-value equality (``normalized_value = :normalized``), NEVER substring/ILIKE — so
    there are NO false positives BY CONSTRUCTION: searching ``"evil.example"`` does NOT match a
    stored ``"evil.example.com"`` (a substring search would). The indicator is normalized the SAME
    way the entity store normalizes on ingest (via ``detect.py`` — domain/hash/ETH lower-cased, CVE
    upper-cased, …), so ``"EVIL.EXAMPLE"`` matches a stored ``"evil.example"``; an unrecognized form
    falls back to a trim+lower key and is matched best-effort (never a crash). Each hit carries the
    entity's tier (R4) so a caller can say 'appears in case X as a CONFIRMED FileHash'.

    SELECT-only (R5): reads entities + their case, writes NOTHING, and — like ``/search`` — is NOT
    audited (a read is not a state change, R10; auditing every match would itself be a write and
    break the single-write-route invariant). An indicator with no exact match returns
    ``match_count`` 0 — a clean 200, never a 500.
    """
    return serialize.match(service.match_indicator(session, indicator))


@router.get("/wazuh/alerts", response_model=WazuhAlertsResponse, tags=["wazuh"])
def get_wazuh_alerts(
    limit: int = Query(default=50, ge=1, le=200, description="Max recent alerts (newest first)."),
    min_level: int | None = Query(
        default=None, ge=0, le=15, description="Only alerts with rule.level >= this severity."
    ),
    agent: str | None = Query(
        default=None, max_length=256, description="Narrow to one agent (id or name)."
    ),
    since: datetime | None = Query(
        default=None, description="Only alerts at/after this UTC instant (@timestamp)."
    ),
    until: datetime | None = Query(
        default=None, description="Only alerts at/before this UTC instant (@timestamp)."
    ),
    module: WazuhModule = Depends(get_wazuh_module),
) -> WazuhAlertsResponse:
    """READ-ONLY Wazuh alert feed — recent alerts, newest first, that LAUNCH investigation.

    Wazuh is an alert SOURCE only: QAIF reads FROM the Indexer and NEVER writes to it. An alert is a
    SIGNAL, not evidence and not custody — acting on one means explicitly opening a case / adding
    findings via the EXISTING write routes. So this is a pure read (like ``/lookup``): no
    write-session, no role gate (both roles may read this free intel), and it is NOT a write route
    (the guard stays at four). Stale historical indices (``2025.*``) are excluded at the source so
    old test data can never pollute a live feed.

    Optional filters give a usable landing feed without a full query DSL: ``min_level`` (severity
    floor), ``agent`` (id or name), and a ``since``/``until`` UTC window. Each alert carries R8
    timestamps (UTC + original offset) and any indicators ``detect.py`` extracted, ready to hand to
    the search engine.

    Degrades cleanly: if the Wazuh box is off or the source is unconfigured, the response is a clean
    ``status: "unavailable"`` / ``"dormant"`` with an EMPTY ``alerts`` list — never a 500.
    """
    feed = module.fetch_recent(
        limit=limit, min_level=min_level, agent=agent, since=since, until=until
    )
    return WazuhAlertsResponse(
        status=feed.status,  # type: ignore[arg-type]
        configured=feed.configured,
        count=len(feed.alerts),
        detail=feed.detail,
        alerts=[WazuhAlert.model_validate(alert) for alert in feed.alerts],
    )


@router.post(
    "/sandbox/submit",
    response_model=SandboxSubmitResponse,
    tags=["sandbox"],
    # NOT a case write. This POST creates NO case, custody, or QAIF database row — it forwards an
    # arbitrary file to the EXTERNAL Triage sandbox for public analysis (like ``POST /lookup``
    # reaches outbound). The marker reclassifies it as a read/query for the single-write-route guard
    # (see modules.api.inventory), so the case write routes stay EXACTLY four.
    openapi_extra={READ_ONLY_QUERY_EXTRA: True},
)
async def sandbox_submit(
    file: UploadFile = File(...),
    client: TriageClient = Depends(get_sandbox_client),
) -> SandboxSubmitResponse:
    """PUBLIC free-analysis: drop an arbitrary file for Triage analysis — NO case, NO custody, NOT
    evidence.

    This is the landing "drop a file for analysis" path, a DIFFERENT act from case-evidence ingest
    (which refuses by default, R9). It knowingly opts into PUBLIC analysis by passing
    ``allow_public_exposure=True`` — but THROUGH the client's own ``_decide`` gate, never around it,
    so the gate stays the single source of truth for the refuse/allow decision. ``sensitive=False``
    because this is an arbitrary landing file, not case-derived evidence. The submit is recorded to
    the audit log by the client (R10, an external public action).

    It creates no case, no custody, and no evidence, and touches none of the case machinery — a
    public submission can NEVER be laundered into evidence through this route. Returns ``sample_id``
    + an initial ``status`` so the UI can poll ``GET /sandbox/report/{sample_id}``.

    Degrades cleanly: if the client's consent gate REFUSES the submission, that is surfaced honestly
    as a 403 (never forced); if Triage is unreachable/unconfigured/errors, that is a clean 502 — a
    public submission failure is never a 500 crash.
    """
    contents = await file.read()
    filename = (file.filename or "").strip() or "upload.bin"
    try:
        sample_id = client.submit(
            contents,
            filename=filename,
            allow_public_exposure=True,  # the landing path knowingly opts into public analysis...
            sensitive=False,  # ...on an arbitrary, non-case file (never case-derived evidence)
        )
    except PublicExposureRefused as exc:
        # The client's consent gate refused — surface it, do not force it.
        raise SandboxRefusedError(str(exc)) from exc
    except TriageError as exc:
        # Unreachable / unconfigured / auth / rate-limited — a clean upstream failure, not a 500.
        raise SandboxUnavailableError(str(exc)) from exc
    return SandboxSubmitResponse(sample_id=sample_id, status=_SANDBOX_SUBMITTED_STATUS)


@router.get("/sandbox/report/{sample_id}", response_model=SandboxReportResponse, tags=["sandbox"])
def sandbox_report(
    sample_id: str,
    client: TriageClient = Depends(get_sandbox_client),
) -> SandboxReportResponse:
    """PUBLIC free-analysis poll: the Triage status, and the full report once ready — READ-ONLY.

    Polls the sample's current status (``pending`` / ``running`` / ``reported`` / ``failed`` / …).
    Once ``reported`` it returns the full ``overview.json`` report (score, signatures, behaviour);
    while still running ``report`` is ``None``. This is public intel about an arbitrary file — NOT
    evidence and NOT under custody; it writes NOTHING to QAIF.

    Degrades cleanly: an unknown sample id is a 404; an unreachable/errored sandbox is a 502 — never
    a 500. A benign race where the sample flips to ``reported`` but the overview is momentarily not
    retrievable is treated as still-running (``report`` stays ``None``), never a crash.
    """
    try:
        status = client.poll(sample_id)
        report: dict[str, Any] | None = None
        if status == _STATUS_REPORTED:
            try:
                report = client.report(sample_id)
            except ReportNotAvailableError:
                # Reported-but-overview-not-yet-retrievable race: treat as still pending, not error.
                report = None
    except SampleNotFoundError as exc:
        raise SandboxSampleNotFoundError(str(exc)) from exc
    except TriageError as exc:
        raise SandboxUnavailableError(str(exc)) from exc
    return SandboxReportResponse(sample_id=sample_id, status=status, report=report)
