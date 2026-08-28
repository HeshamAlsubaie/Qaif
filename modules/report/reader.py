"""Assemble a case into a database-free :class:`CaseData` — READ-ONLY (SELECT only).

The reader issues only ``select(...)`` statements: it never adds, updates, or deletes a row, so
the generator cannot alter the case it reports on. It reads the confirmed and probabilistic
findings from their SEPARATE tables (R4), walks each evidence item's custody chain and re-verifies
it (R2/R3), derives each entity's evidence grounding from the relationships that touch it (so an
orphan surfaces as unsupported), and reads AI suggestions from ``ai_suggestions`` only (R6).
Timeline and correlation outputs are produced by Layer 4 and injected — the report is renderable
from Postgres alone, with those sections empty when no Layer-4 output is supplied.
"""

from __future__ import annotations

from collections import defaultdict

from sqlalchemy import select
from sqlalchemy.orm import Session

from core.audit.models import AuditLog
from core.cases.models import Case
from core.db.models import (
    AiSuggestion,
    Entity,
    Evidence,
    Finding,
    ProbabilisticFinding,
    Relationship,
)
from core.evidence.custody import verify_chain
from core.evidence.models import ChainOfCustody

from .errors import CaseNotFoundError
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
    TimelineAmbiguity,
    TimelineEventItem,
)


class CaseReader:
    """Reads one case out of Postgres into a :class:`CaseData`. Never writes."""

    def __init__(self, session: Session) -> None:
        self._session = session

    def read_case(
        self,
        case_id: int,
        *,
        timeline_events: tuple[TimelineEventItem, ...] = (),
        timeline_ambiguities: tuple[TimelineAmbiguity, ...] = (),
        timeline_summary: str | None = None,
        correlations: tuple[CorrelationItem, ...] = (),
    ) -> CaseData:
        """Assemble *case_id* into a :class:`CaseData`. Raises if the case does not exist.

        Layer-4 outputs (timeline, correlations) are injected — the report does not recompute
        analysis. When omitted, those sections are empty.
        """
        case = self._session.get(Case, case_id)
        if case is None:
            raise CaseNotFoundError(f"case {case_id} does not exist")

        entity_evidence = self._entity_evidence_map(case_id)
        return CaseData(
            case=self._case_info(case),
            evidence=self._evidence(case_id),
            confirmed_findings=self._confirmed_findings(case_id),
            probabilistic_findings=self._probabilistic_findings(case_id),
            entities=self._entities(case_id, entity_evidence),
            relationships=self._relationships(case_id),
            timeline_events=timeline_events,
            timeline_ambiguities=timeline_ambiguities,
            timeline_summary=timeline_summary,
            correlations=correlations,
            ai_suggestions=self._ai_suggestions(case_id),
            audit=self._audit(case_id),
        )

    # -- sections -----------------------------------------------------------

    def _case_info(self, case: Case) -> CaseInfo:
        return CaseInfo(
            case_id=case.id,
            case_number=case.case_number,
            title=case.title,
            status=case.status,
            classification=case.classification,
            opened_at=case.opened_at,
            opened_by=case.opened_by,
            closed_at=case.closed_at,
        )

    def _evidence(self, case_id: int) -> tuple[EvidenceItem, ...]:
        rows = self._session.scalars(
            select(Evidence).where(Evidence.case_id == case_id).order_by(Evidence.id.asc())
        ).all()
        return tuple(self._evidence_item(row) for row in rows)

    def _evidence_item(self, row: Evidence) -> EvidenceItem:
        entries = self._session.scalars(
            select(ChainOfCustody)
            .where(ChainOfCustody.evidence_id == row.id)
            .order_by(ChainOfCustody.id.asc())
        ).all()
        chain = tuple(
            CustodyEntry(
                sequence=index,
                action=entry.action,
                actor=entry.actor,
                recorded_at=entry.recorded_at,
                details=entry.details,
                prev_hash=entry.prev_hash,
                entry_hash=entry.entry_hash,
            )
            for index, entry in enumerate(entries)
        )
        report = verify_chain(self._session, row.id)
        return EvidenceItem(
            evidence_id=row.id,
            original_filename=row.original_filename,
            evidence_type=row.evidence_type,
            sha256=row.sha256,
            size_bytes=row.size_bytes,
            source=row.source_description,
            acquired_at=row.acquired_at,
            acquired_at_original_tz=row.acquired_at_original_tz,
            acquired_by=row.acquired_by,
            storage_version_id=row.storage_version_id,
            custody_chain=chain,
            custody_verified=report.valid,
            custody_error=report.reason,
        )

    def _confirmed_findings(self, case_id: int) -> tuple[FindingItem, ...]:
        rows = self._session.scalars(
            select(Finding).where(Finding.case_id == case_id).order_by(Finding.id.asc())
        ).all()
        return tuple(
            FindingItem(
                finding_id=row.id,
                module_id=row.module_id,
                severity=row.severity,
                title=row.title,
                description=row.description,
                observed_at=row.observed_at,
                observed_at_original_tz=row.observed_at_original_tz,
                cited_evidence_ids=(row.evidence_id,),
            )
            for row in rows
        )

    def _probabilistic_findings(self, case_id: int) -> tuple[FindingItem, ...]:
        rows = self._session.scalars(
            select(ProbabilisticFinding)
            .where(ProbabilisticFinding.case_id == case_id)
            .order_by(ProbabilisticFinding.id.asc())
        ).all()
        return tuple(
            FindingItem(
                finding_id=row.id,
                module_id=row.module_id,
                severity=row.severity,
                title=row.title,
                description=row.description,
                observed_at=row.observed_at,
                observed_at_original_tz=row.observed_at_original_tz,
                cited_evidence_ids=(row.evidence_id,),
                confidence=row.confidence,
                method_description=row.method_description,
                limitations=row.limitations,
            )
            for row in rows
        )

    def _entity_evidence_map(self, case_id: int) -> dict[int, set[int]]:
        """Derive each entity's evidence grounding from the edges that touch it (R4 §4.1).

        An entity is grounded by the evidence backing any relationship it participates in; an entity
        with no such edge has no derivable evidence and will be flagged unsupported (orphan).
        """
        rows = self._session.scalars(
            select(Relationship).where(Relationship.case_id == case_id)
        ).all()
        mapping: dict[int, set[int]] = defaultdict(set)
        for row in rows:
            mapping[row.source_entity_id].add(row.evidence_id)
            mapping[row.target_entity_id].add(row.evidence_id)
        return mapping

    def _entities(
        self, case_id: int, entity_evidence: dict[int, set[int]]
    ) -> tuple[EntityItem, ...]:
        rows = self._session.scalars(
            select(Entity).where(Entity.case_id == case_id).order_by(Entity.id.asc())
        ).all()
        return tuple(
            EntityItem(
                entity_id=row.id,
                entity_type=row.entity_type,
                value=row.value,
                normalized_value=row.normalized_value,
                # An entity carrying a confidence is a probabilistic assertion; otherwise confirmed.
                tier="probabilistic" if row.confidence is not None else "confirmed",
                cited_evidence_ids=tuple(sorted(entity_evidence.get(row.id, set()))),
            )
            for row in rows
        )

    def _relationships(self, case_id: int) -> tuple[RelationshipItem, ...]:
        rows = self._session.scalars(
            select(Relationship)
            .where(Relationship.case_id == case_id)
            .order_by(Relationship.id.asc())
        ).all()
        return tuple(
            RelationshipItem(
                relationship_id=row.id,
                rel_type=row.rel_type,
                source_entity_id=row.source_entity_id,
                target_entity_id=row.target_entity_id,
                tier="probabilistic" if row.confidence is not None else "confirmed",
                evidence_id=row.evidence_id,
                confidence=row.confidence,
            )
            for row in rows
        )

    def _ai_suggestions(self, case_id: int) -> tuple[AiSuggestionItem, ...]:
        rows = self._session.scalars(
            select(AiSuggestion)
            .where(AiSuggestion.case_id == case_id)
            .order_by(AiSuggestion.id.asc())
        ).all()
        return tuple(
            AiSuggestionItem(
                suggestion_id=row.id,
                provider=row.provider,
                model_name=row.model_name,
                output_text=row.output_text,
                reasoning=row.reasoning,
                output_type=row.output_type,
                machine_inferred=row.machine_inferred,
                status=row.status,
                reviewed_by=row.reviewed_by,
                reviewed_at=row.reviewed_at,
                cited_evidence_ids=tuple(row.cited_evidence_ids),
            )
            for row in rows
        )

    def _audit(self, case_id: int) -> tuple[AuditEntry, ...]:
        rows = self._session.scalars(
            select(AuditLog).where(AuditLog.case_id == case_id).order_by(AuditLog.id.asc())
        ).all()
        return tuple(
            AuditEntry(
                action=row.action,
                actor=row.actor,
                target=row.target,
                occurred_at=row.occurred_at,
                occurred_at_original_tz=row.occurred_at_original_tz,
                request_id=row.request_id,
                ip_address=row.ip_address,
            )
            for row in rows
        )
