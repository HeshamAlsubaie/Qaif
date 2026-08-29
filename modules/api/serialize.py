"""Pure serializers: assembled DTOs → the API's Pydantic contract (no database access).

Every function here takes a database-free DTO (a :class:`~modules.report.models.CaseData`, a
:class:`~modules.correlation.timeline.models.TimelineResult`, or the correlation views) and returns
a response model. Tier separation is preserved verbatim — a probabilistic item never lands in a
confirmed list — and AI suggestions are serialized as their own resource, flagged unverified (R6).

It also converts the Layer-4 outputs into the report module's injection DTOs, so ``/report`` can
render the canonical 6.1 document over the SAME timeline/correlation data the other endpoints show.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from modules.correlation.timeline import FINDING_SUMMARY, TimelineResult
from modules.report import (
    CaseData,
    CorrelationItem,
    TimelineEventItem,
)
from modules.report import (
    TimelineAmbiguity as ReportTimelineAmbiguity,
)

from .correlations import CorrelationView
from .schemas import (
    CaseCounts,
    CaseSummaryResponse,
    CorrelationResponse,
    CorrelationsResponse,
    CryptoOriginResponse,
    CryptoTraceFindingResponse,
    CryptoTraceResponse,
    CryptoTraceSummaryResponse,
    CryptoTransactionResponse,
    CryptoWalletResponse,
    CustodyEntryResponse,
    EvidenceItemResponse,
    EvidenceResponse,
    FindingResponse,
    FindingsResponse,
    GraphEdge,
    GraphNode,
    GraphResponse,
    MatchEntityHit,
    MatchResponse,
    SearchCaseHit,
    SearchCounts,
    SearchEntityHit,
    SearchEvidenceHit,
    SearchFindingHit,
    SearchResponse,
    SuggestionResponse,
    SuggestionsResponse,
    TimelineAmbiguityResponse,
    TimelineEventResponse,
    TimelineResponse,
)

if TYPE_CHECKING:
    from .service import (
        CryptoTraceData,
        EntityHit,
        EvidenceHit,
        FindingHit,
        MatchResult,
        SearchResult,
    )

_SUGGESTIONS_NOTICE = (
    "AI-GENERATED and UNVERIFIED — advisory leads awaiting human review. NOT EVIDENCE. "
    "A suggestion enters the case only after explicit human approval (R6)."
)


# -- case header ------------------------------------------------------------


def case_summary(data: CaseData) -> CaseSummaryResponse:
    """Case header plus a count of each section (a cheap dashboard summary)."""
    info = data.case
    return CaseSummaryResponse(
        case_id=info.case_id,
        case_number=info.case_number,
        title=info.title,
        status=info.status,
        classification=info.classification,
        opened_at=info.opened_at,
        opened_by=info.opened_by,
        closed_at=info.closed_at,
        counts=CaseCounts(
            evidence=len(data.evidence),
            entities=len(data.entities),
            relationships=len(data.relationships),
            confirmed_findings=len(data.confirmed_findings),
            probabilistic_findings=len(data.probabilistic_findings),
            ai_suggestions=len(data.ai_suggestions),
        ),
    )


# -- graph ------------------------------------------------------------------

# The main correlation graph excludes the crypto fund-flow trace (Wallet/Transaction entities);
# crypto lives in the Crypto section (GET /cases/{case_id}/crypto). This is an intentional
# forensic-presentation boundary, NOT a data change: a dense 275-wallet / 705-transaction trace
# would drown the ~12 high-level Diamond-level entities (ThreatActor, MalwareFamily, VictimOrg,
# Domain, IP, URL, OnionAddress, FileHash, Alias) that make the main graph a readable
# "who/what/why". The entities remain stored and append-only (R3); this is a READ FILTER on this
# endpoint only, and GET /cases/{case_id}/crypto still returns the full trace.
_CRYPTO_TRACE_ENTITY_TYPES = frozenset({"Wallet", "Transaction"})


def graph(data: CaseData) -> GraphResponse:
    """Entities → nodes and relationships → edges, EACH carrying its tier (R4).

    Excludes the crypto fund-flow trace (Wallet/Transaction entities and any edge touching one),
    so the main graph shows only the high-level investigation story (see
    ``_CRYPTO_TRACE_ENTITY_TYPES``). This is a presentation-scope read filter; nothing is deleted
    (R3) and ``/crypto`` is untouched.
    """
    nodes = [
        GraphNode(
            entity_id=e.entity_id,
            entity_type=e.entity_type,
            value=e.value,
            normalized_value=e.normalized_value,
            tier=e.tier,  # type: ignore[arg-type]
            cited_evidence_ids=list(e.cited_evidence_ids),
        )
        for e in data.entities
        if e.entity_type not in _CRYPTO_TRACE_ENTITY_TYPES
    ]
    # Drop any edge whose source OR target was excluded above, so no edge dangles at a removed node.
    present_ids = {n.entity_id for n in nodes}
    edges = [
        GraphEdge(
            relationship_id=r.relationship_id,
            rel_type=r.rel_type,
            source_entity_id=r.source_entity_id,
            target_entity_id=r.target_entity_id,
            tier=r.tier,  # type: ignore[arg-type]
            evidence_id=r.evidence_id,
            confidence=r.confidence,
        )
        for r in data.relationships
        if r.source_entity_id in present_ids and r.target_entity_id in present_ids
    ]
    return GraphResponse(case_id=data.case.case_id, nodes=nodes, edges=edges)


# -- evidence ---------------------------------------------------------------


def evidence(data: CaseData) -> EvidenceResponse:
    """Evidence manifest: SHA-256 (R2) + the ordered, verified custody chain (R3)."""
    items = [
        EvidenceItemResponse(
            evidence_id=ev.evidence_id,
            original_filename=ev.original_filename,
            evidence_type=ev.evidence_type,
            sha256=ev.sha256,
            size_bytes=ev.size_bytes,
            source=ev.source,
            acquired_at=ev.acquired_at,
            acquired_at_original_tz=ev.acquired_at_original_tz,
            acquired_by=ev.acquired_by,
            storage_version_id=ev.storage_version_id,
            custody_verified=ev.custody_verified,
            custody_error=ev.custody_error,
            custody_chain=[
                CustodyEntryResponse(
                    sequence=c.sequence,
                    action=c.action,
                    actor=c.actor,
                    recorded_at=c.recorded_at,
                    details=c.details,
                    prev_hash=c.prev_hash,
                    entry_hash=c.entry_hash,
                )
                for c in ev.custody_chain
            ],
        )
        for ev in data.evidence
    ]
    return EvidenceResponse(case_id=data.case.case_id, evidence=items)


# -- findings ---------------------------------------------------------------


def _finding(f: object) -> FindingResponse:
    # f is a modules.report.models.FindingItem — kept structural to avoid a type import here.
    return FindingResponse(
        finding_id=f.finding_id,  # type: ignore[attr-defined]
        module_id=f.module_id,  # type: ignore[attr-defined]
        severity=f.severity,  # type: ignore[attr-defined]
        title=f.title,  # type: ignore[attr-defined]
        description=f.description,  # type: ignore[attr-defined]
        observed_at=f.observed_at,  # type: ignore[attr-defined]
        observed_at_original_tz=f.observed_at_original_tz,  # type: ignore[attr-defined]
        cited_evidence_ids=list(f.cited_evidence_ids),  # type: ignore[attr-defined]
        confidence=f.confidence,  # type: ignore[attr-defined]
        method_description=f.method_description,  # type: ignore[attr-defined]
        limitations=f.limitations,  # type: ignore[attr-defined]
    )


def findings(data: CaseData) -> FindingsResponse:
    """Confirmed and probabilistic findings in SEPARATE lists — never merged (R4)."""
    return FindingsResponse(
        case_id=data.case.case_id,
        confirmed=[_finding(f) for f in data.confirmed_findings],
        probabilistic=[_finding(f) for f in data.probabilistic_findings],
    )


# -- suggestions (R6) -------------------------------------------------------


def suggestions(data: CaseData) -> SuggestionsResponse:
    """AI suggestions as their own resource, each flagged AI-generated + unverified (R6)."""
    items = [
        SuggestionResponse(
            suggestion_id=s.suggestion_id,
            provider=s.provider,
            model_name=s.model_name,
            output_text=s.output_text,
            reasoning=s.reasoning,
            output_type=s.output_type,
            unverified=True,
            awaiting_review=(s.status == "pending"),
            status=s.status,
            reviewed_by=s.reviewed_by,
            reviewed_at=s.reviewed_at,
            cited_evidence_ids=list(s.cited_evidence_ids),
        )
        for s in data.ai_suggestions
    ]
    return SuggestionsResponse(case_id=data.case.case_id, notice=_SUGGESTIONS_NOTICE, items=items)


# -- crypto funds-flow trace ------------------------------------------------


def crypto_trace(data: CryptoTraceData) -> CryptoTraceResponse:
    """Shape the stored crypto trace: origin + wallets + transactions + summary + findings (R4).

    Everything is probabilistic — confidence per wallet/transaction is surfaced so the view can show
    hop-decay — and an absent trace serializes as a clean ``present=False`` empty structure."""
    origin = None
    if data.origin is not None:
        o = data.origin
        origin = CryptoOriginResponse(
            entity_id=o.entity_id,
            value=o.value,
            normalized_value=o.normalized_value,
            chain=o.chain,
            confidence=o.confidence,
            sanction_provenance=o.sanction_provenance,
            reference_evidence_id=o.reference_evidence_id,
        )
    return CryptoTraceResponse(
        case_id=data.case_id,
        present=data.present,
        origin=origin,
        summary=CryptoTraceSummaryResponse(
            total_wallets=data.summary.total_wallets,
            total_transactions=data.summary.total_transactions,
            total_funded_edges=data.summary.total_funded_edges,
            max_hop=data.summary.max_hop,
            truncation_findings=data.summary.truncation_findings,
            finding_count=data.summary.finding_count,
        ),
        wallets=[
            CryptoWalletResponse(
                entity_id=w.entity_id,
                value=w.value,
                normalized_value=w.normalized_value,
                chain=w.chain,
                hop=w.hop,
                tier=w.tier,  # type: ignore[arg-type]
                confidence=w.confidence,
            )
            for w in data.wallets
        ],
        transactions=[
            CryptoTransactionResponse(
                entity_id=t.entity_id,
                txid=t.txid,
                chain=t.chain,
                amount=t.amount,
                hop=t.hop,
                source_addresses=list(t.source_addresses),
                target_addresses=list(t.target_addresses),
                timestamp=t.timestamp,
                original_tz=t.original_tz,
                tier=t.tier,  # type: ignore[arg-type]
                confidence=t.confidence,
            )
            for t in data.transactions
        ],
        findings=[
            CryptoTraceFindingResponse(
                finding_id=f.finding_id,
                module_id=f.module_id,
                severity=f.severity,
                title=f.title,
                description=f.description,
                confidence=f.confidence,
                method_description=f.method_description,
                limitations=f.limitations,
                observed_at=f.observed_at,
                observed_at_original_tz=f.observed_at_original_tz,
                truncation=f.truncation,
            )
            for f in data.findings
        ],
    )


# -- timeline ---------------------------------------------------------------


def timeline(result: TimelineResult) -> TimelineResponse:
    """Reconciled events + their ambiguity findings, kept intact (assumed-tz/overlap/skew/tie)."""
    events = [
        TimelineEventResponse(
            event_key=ev.event_key,
            utc=ev.utc,
            original_tz=ev.original_tz,
            original_local=ev.original_local,
            tz_assumed=ev.tz_assumed,
            precision=ev.precision,
            source_module=ev.source_module,
            event_kind=ev.event_kind,
            entity_ids=list(ev.entity_ids),
            has_linked_entity=ev.has_linked_entity,
        )
        for ev in result.events
    ]
    ambiguities = [
        TimelineAmbiguityResponse(
            kind=f.kind,
            summary=f.summary,
            confidence=f.confidence if f.confidence is not None else 0.0,
            method_description=f.method_description,
            limitations=f.limitations,
            event_keys=list(f.event_keys),
            entity_ids=list(f.entity_ids),
        )
        for f in result.probabilistic_findings
    ]
    summaries = [f.summary for f in result.findings if f.kind == FINDING_SUMMARY]
    return TimelineResponse(
        case_id=result.case_id,
        summary=summaries[0] if summaries else None,
        events=events,
        ambiguities=ambiguities,
    )


# -- correlations (4.3) -----------------------------------------------------


def correlations(
    case_id: int, views: tuple[CorrelationView, ...], note: str
) -> CorrelationsResponse:
    """Probabilistic-only correlations with convergence confidence + signals."""
    return CorrelationsResponse(
        case_id=case_id,
        note=note,
        correlations=[
            CorrelationResponse(
                source_key=v.source_key,
                target_key=v.target_key,
                source_entity=v.source_entity,
                target_entity=v.target_entity,
                signal_kinds=list(v.signal_kinds),
                independent_signal_count=v.independent_signal_count,
                single_signal=v.single_signal,
                confidence=v.confidence,
                cited_evidence_ids=list(v.cited_evidence_ids),
            )
            for v in views
        ],
    )


# -- case search ------------------------------------------------------------


def _search_evidence(h: EvidenceHit) -> SearchEvidenceHit:
    return SearchEvidenceHit(
        case_id=h.case_id,
        evidence_id=h.evidence_id,
        original_filename=h.original_filename,
        evidence_type=h.evidence_type,
        sha256=h.sha256,
        source_description=h.source_description,
        acquired_at=h.acquired_at,
        acquired_at_original_tz=h.acquired_at_original_tz,
    )


def _search_entity(h: EntityHit) -> SearchEntityHit:
    return SearchEntityHit(
        case_id=h.case_id,
        entity_id=h.entity_id,
        entity_type=h.entity_type,
        value=h.value,
        normalized_value=h.normalized_value,
        tier=h.tier,  # type: ignore[arg-type]
        confidence=h.confidence,
        first_seen=h.first_seen,
        first_seen_original_tz=h.first_seen_original_tz,
        last_seen=h.last_seen,
        last_seen_original_tz=h.last_seen_original_tz,
    )


def _search_finding(h: FindingHit) -> SearchFindingHit:
    return SearchFindingHit(
        case_id=h.case_id,
        finding_id=h.finding_id,
        module_id=h.module_id,
        severity=h.severity,
        title=h.title,
        description=h.description,
        tier=h.tier,  # type: ignore[arg-type]
        confidence=h.confidence,
        method_description=h.method_description,
        limitations=h.limitations,
        observed_at=h.observed_at,
        observed_at_original_tz=h.observed_at_original_tz,
    )


def search(result: SearchResult) -> SearchResponse:
    """Grouped search hits → response, with confirmed/probabilistic findings in DISTINCT lists (R4).

    The two finding lists are populated from the service's two separate tuples — a probabilistic
    hit is never placed in the confirmed list — so a client can badge each tier without inferring.
    """
    return SearchResponse(
        query=result.query,
        case_id=result.case_id,
        counts=SearchCounts(
            cases=len(result.cases),
            evidence=len(result.evidence),
            entities=len(result.entities),
            findings_confirmed=len(result.findings_confirmed),
            findings_probabilistic=len(result.findings_probabilistic),
        ),
        cases=[
            SearchCaseHit(
                case_id=c.case_id,
                case_number=c.case_number,
                title=c.title,
                classification=c.classification,
                status=c.status,
                opened_at=c.opened_at,
                closed_at=c.closed_at,
            )
            for c in result.cases
        ],
        evidence=[_search_evidence(e) for e in result.evidence],
        entities=[_search_entity(e) for e in result.entities],
        findings_confirmed=[_search_finding(f) for f in result.findings_confirmed],
        findings_probabilistic=[_search_finding(f) for f in result.findings_probabilistic],
        truncated=dict(result.truncated),
    )


# -- cross-case exact match -------------------------------------------------


def match(result: MatchResult) -> MatchResponse:
    """Exact cross-case match hits → response. Each entity carries its R4 tier, so a caller can say
    'appears in case X as a CONFIRMED FileHash'. ``match_count`` is the number of matching entities;
    ``normalized`` is the exact key both sides shared (no substring, no false positives)."""
    return MatchResponse(
        indicator=result.indicator,
        normalized=result.normalized,
        detected_type=result.detected_type,
        match_count=len(result.matches),
        matches=[
            MatchEntityHit(
                case_id=m.case_id,
                case_title=m.case_title,
                entity_id=m.entity_id,
                entity_type=m.entity_type,
                matched_value=m.matched_value,
                normalized_value=m.normalized_value,
                tier=m.tier,  # type: ignore[arg-type]
            )
            for m in result.matches
        ],
    )


# -- report injection DTOs (Layer-4 → report.case) --------------------------


def timeline_report_items(
    result: TimelineResult,
) -> tuple[tuple[TimelineEventItem, ...], tuple[ReportTimelineAmbiguity, ...], str | None]:
    """Convert a :class:`TimelineResult` into the report module's injection DTOs.

    Per-event evidence grounding is not part of the timeline model, so ``cited_evidence_ids`` is
    left empty here (the report derives evidence grounding from relationships elsewhere).
    """
    events = tuple(
        TimelineEventItem(
            event_key=ev.event_key,
            utc=ev.utc,
            original_tz=ev.original_tz,
            original_local=ev.original_local,
            tz_assumed=ev.tz_assumed,
            precision=ev.precision,
            source_module=ev.source_module,
            event_kind=ev.event_kind,
            entity_ids=ev.entity_ids,
            cited_evidence_ids=(),
        )
        for ev in result.events
    )
    ambiguities = tuple(
        ReportTimelineAmbiguity(
            kind=f.kind,
            summary=f.summary,
            confidence=f.confidence if f.confidence is not None else 0.0,
            event_keys=f.event_keys,
            entity_ids=f.entity_ids,
        )
        for f in result.probabilistic_findings
    )
    summaries = [f.summary for f in result.findings if f.kind == FINDING_SUMMARY]
    return events, ambiguities, (summaries[0] if summaries else None)


def correlation_report_items(
    views: tuple[CorrelationView, ...],
) -> tuple[CorrelationItem, ...]:
    """Convert correlation views into the report module's :class:`CorrelationItem` DTOs."""
    return tuple(
        CorrelationItem(
            source_key=v.source_key,
            target_key=v.target_key,
            source_entity=v.source_entity,
            target_entity=v.target_entity,
            signal_kinds=v.signal_kinds,
            independent_signal_count=v.independent_signal_count,
            single_signal=v.single_signal,
            confidence=v.confidence,
            cited_evidence_ids=v.cited_evidence_ids,
        )
        for v in views
    )
