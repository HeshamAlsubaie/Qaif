"""The Postgres read-side: load a case's entities/relationships (the source of truth) as DTOs.

Layer 4 READS Layer 2/3 output from Postgres and never re-runs a module or calls an external
API (§4 downward-only dependency). This translates the ORM rows into the pure
:class:`~modules.correlation.graph.models.CaseGraphData` the planner consumes, keeping the
correlation logic free of SQLAlchemy. It reads only; it writes nothing to Postgres — custody,
audit, and WORM refs stay untouched and authoritative.
"""

from __future__ import annotations

from typing import Protocol, runtime_checkable

from sqlalchemy import select
from sqlalchemy.orm import Session

from core.db.models import Entity as EntityModel
from core.db.models import Relationship as RelationshipModel

from .models import CaseGraphData, EntityRow, RelationshipRow


@runtime_checkable
class GraphSource(Protocol):
    """A read source of one case's projected entities/relationships."""

    def read(self, case_id: int) -> CaseGraphData: ...

    def case_ids(self) -> list[int]: ...


class PostgresGraphSource:
    """Reads the ``entities``/``relationships`` tables for a case into projection DTOs."""

    def __init__(self, session: Session) -> None:
        self._session = session

    def read(self, case_id: int) -> CaseGraphData:
        """Load every entity and relationship of *case_id* from Postgres (read-only)."""
        entity_rows = self._session.scalars(
            select(EntityModel).where(EntityModel.case_id == case_id)
        ).all()
        relationship_rows = self._session.scalars(
            select(RelationshipModel).where(RelationshipModel.case_id == case_id)
        ).all()
        entities = tuple(
            EntityRow(
                entity_id=row.id,
                case_id=row.case_id,
                entity_type=row.entity_type,
                value=row.value,
                normalized_value=row.normalized_value,
                source_module=row.source_module,
                confidence=row.confidence,
                attributes=dict(row.attributes or {}),
            )
            for row in entity_rows
        )
        relationships = tuple(
            RelationshipRow(
                relationship_id=row.id,
                case_id=row.case_id,
                source_entity_id=row.source_entity_id,
                target_entity_id=row.target_entity_id,
                rel_type=row.rel_type,
                source_module=row.source_module,
                evidence_id=row.evidence_id,
                confidence=row.confidence,
            )
            for row in relationship_rows
        )
        return CaseGraphData(case_id=case_id, entities=entities, relationships=relationships)

    def case_ids(self) -> list[int]:
        """Every case id that has at least one entity (for a full rebuild)."""
        rows = self._session.scalars(select(EntityModel.case_id).distinct()).all()
        return sorted(set(rows))
