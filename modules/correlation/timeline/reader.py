"""The Postgres read-side: load a case's timestamped events (the source of truth) as DTOs.

Layer 4 READS Layer 2/3 output and never re-runs a module or calls an external API (§4
downward-only). This turns the timestamped rows across the event-bearing tables — entities
(first/last seen), relationships, findings, probabilistic findings, and evidence acquisitions —
into R8-complete :class:`TimelineEvent`s keyed to their Postgres row/entity ids, so the timeline
joins the 4.1 graph on the same ids. It reads only; custody/audit/WORM stay authoritative.

The ``*_original_tz`` companion is read verbatim: a real zone is kept, a blank/"unknown" marker
is surfaced as an unrecorded (assumed) tz (ambiguity #1) — never silently trusted.
"""

from __future__ import annotations

from typing import Protocol, runtime_checkable

from sqlalchemy import select
from sqlalchemy.orm import Session

from core.db.models import Entity as EntityModel
from core.db.models import Evidence as EvidenceModel
from core.db.models import Finding as FindingModel
from core.db.models import ProbabilisticFinding as ProbabilisticFindingModel
from core.db.models import Relationship as RelationshipModel

from .config import TimelineConfig
from .models import TimelineEvent
from .resolve import make_event

# The synthetic source label for an evidence-acquisition event (the evidence table has no
# source_module column — acquisition is a platform/custody event, not a module output).
_EVIDENCE_SOURCE = "evidence.acquisition"


@runtime_checkable
class TimelineSource(Protocol):
    """A read source of one case's timestamped events."""

    def read(self, case_id: int) -> tuple[TimelineEvent, ...]: ...

    def case_ids(self) -> list[int]: ...


class PostgresTimelineSource:
    """Reads every timestamped row of a case into R8-complete :class:`TimelineEvent`s."""

    def __init__(self, session: Session, config: TimelineConfig) -> None:
        self._session = session
        self._config = config

    def read(self, case_id: int) -> tuple[TimelineEvent, ...]:
        """Load all of *case_id*'s events from Postgres (read-only)."""
        events: list[TimelineEvent] = []
        events.extend(self._entity_events(case_id))
        events.extend(self._relationship_events(case_id))
        events.extend(self._finding_events(case_id))
        events.extend(self._evidence_events(case_id))
        return tuple(events)

    def case_ids(self) -> list[int]:
        rows = self._session.scalars(select(EntityModel.case_id).distinct()).all()
        return sorted(set(rows))

    def _entity_events(self, case_id: int) -> list[TimelineEvent]:
        out: list[TimelineEvent] = []
        for row in self._session.scalars(
            select(EntityModel).where(EntityModel.case_id == case_id)
        ).all():
            attributes = dict(row.attributes or {})
            out.append(
                make_event(
                    case_id=case_id,
                    utc=row.first_seen,
                    raw_original_tz=row.first_seen_original_tz,
                    source_module=row.source_module,
                    event_kind="entity.first_seen",
                    source_row_id=row.id,
                    entity_ids=(row.id,),
                    attributes=attributes,
                    config=self._config,
                )
            )
            # last_seen is a distinct event only when it differs from first_seen.
            if row.last_seen != row.first_seen:
                out.append(
                    make_event(
                        case_id=case_id,
                        utc=row.last_seen,
                        raw_original_tz=row.last_seen_original_tz,
                        source_module=row.source_module,
                        event_kind="entity.last_seen",
                        source_row_id=row.id,
                        entity_ids=(row.id,),
                        attributes=attributes,
                        config=self._config,
                    )
                )
        return out

    def _relationship_events(self, case_id: int) -> list[TimelineEvent]:
        return [
            make_event(
                case_id=case_id,
                utc=row.observed_at,
                raw_original_tz=row.observed_at_original_tz,
                source_module=row.source_module,
                event_kind="relationship",
                source_row_id=row.id,
                entity_ids=(row.source_entity_id, row.target_entity_id),
                attributes=None,
                config=self._config,
            )
            for row in self._session.scalars(
                select(RelationshipModel).where(RelationshipModel.case_id == case_id)
            ).all()
        ]

    def _finding_events(self, case_id: int) -> list[TimelineEvent]:
        out: list[TimelineEvent] = []
        # A finding cites evidence, not entities: no linked entity (recorded, not silent).
        for finding in self._session.scalars(
            select(FindingModel).where(FindingModel.case_id == case_id)
        ).all():
            out.append(
                make_event(
                    case_id=case_id,
                    utc=finding.observed_at,
                    raw_original_tz=finding.observed_at_original_tz,
                    source_module=finding.module_id,
                    event_kind="finding",
                    source_row_id=finding.id,
                    entity_ids=(),
                    attributes=None,
                    config=self._config,
                )
            )
        for prob in self._session.scalars(
            select(ProbabilisticFindingModel).where(ProbabilisticFindingModel.case_id == case_id)
        ).all():
            out.append(
                make_event(
                    case_id=case_id,
                    utc=prob.observed_at,
                    raw_original_tz=prob.observed_at_original_tz,
                    source_module=prob.module_id,
                    event_kind="probabilistic_finding",
                    source_row_id=prob.id,
                    entity_ids=(),
                    attributes=None,
                    config=self._config,
                )
            )
        return out

    def _evidence_events(self, case_id: int) -> list[TimelineEvent]:
        return [
            make_event(
                case_id=case_id,
                utc=row.acquired_at,
                raw_original_tz=row.acquired_at_original_tz,
                source_module=_EVIDENCE_SOURCE,
                event_kind="evidence.acquired",
                source_row_id=row.id,
                entity_ids=(),
                attributes=None,
                config=self._config,
            )
            for row in self._session.scalars(
                select(EvidenceModel).where(EvidenceModel.case_id == case_id)
            ).all()
        ]


class StaticTimelineSource:
    """A dependency-free source: hands back preloaded events per case (for tests)."""

    def __init__(self, *events: TimelineEvent) -> None:
        self._events = events

    def read(self, case_id: int) -> tuple[TimelineEvent, ...]:
        return tuple(e for e in self._events if e.case_id == case_id)

    def case_ids(self) -> list[int]:
        return sorted({e.case_id for e in self._events})
