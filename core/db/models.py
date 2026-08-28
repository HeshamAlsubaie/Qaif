"""SQLAlchemy 2 models for the QAIF relational store (schema only).

This module defines the persistent home for what the Plugin Contract emits
(``core.contracts``): evidence, entities, relationships, and findings. The
``Case`` root lives in ``core.cases.models`` but shares this metadata.

Forensic invariants enforced here at the database level:

* **R4 / R6** — confirmed and probabilistic output are *separate tables*
  (``findings`` vs ``probabilistic_findings``), not a nullable column or a flag;
  AI output has its own ``ai_suggestions`` table and can never be written to the
  evidence/entity/finding tables.
* **R8** — every timestamp is ``TIMESTAMP WITH TIME ZONE`` stored in UTC (see
  :class:`core.db.types.UtcDateTime`), and each carries a NOT NULL
  ``*_original_tz`` companion recording the source zone.
* **Custody** — evidence and entities are never cascade-deleted; every
  ``case_id`` foreign key is ``ON DELETE RESTRICT`` so a case cannot be deleted
  while any child row (evidence above all) still references it.

No hashing, storage, or ingestion logic lives here — this is the schema.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any

from sqlalchemy import (
    BigInteger,
    Boolean,
    CheckConstraint,
    Float,
    ForeignKey,
    Identity,
    Index,
    String,
    Text,
    UniqueConstraint,
    text,
)
from sqlalchemy.dialects.postgresql import ARRAY, JSONB
from sqlalchemy.orm import Mapped, mapped_column

from core.db.base import Base
from core.db.types import UtcDateTime

# Reusable range predicate for a nullable confidence score (0..1 or NULL).
_NULLABLE_CONFIDENCE = "confidence IS NULL OR (confidence >= 0 AND confidence <= 1)"


class Evidence(Base):
    """One piece of acquired evidence, joined to a case under custody (R1/R2).

    Two timezone fields that are **not interchangeable** — populating one with
    the other's value yields a timeline that is silently wrong (no test catches
    it):

    * ``acquired_at_original_tz`` — R8 provenance: the zone carried by the
      *acquisition* timestamp (``acquired_at``) as ingested, before it was
      normalized to UTC. Always known (it travels with the timestamp), hence
      NOT NULL.
    * ``original_timezone`` — the *source system's own clock zone*: the device,
      host, or log source the evidence came from (e.g. a disk image's local
      zone). Frequently unknown at acquisition, hence nullable. It describes the
      evidence's internal clock, not the acquisition event.
    """

    __tablename__ = "evidence"

    id: Mapped[int] = mapped_column(BigInteger, Identity(), primary_key=True)
    # NOT NULL case FK; RESTRICT so a case cannot be deleted while evidence
    # references it — evidence deletion is a custody event, not a cleanup.
    case_id: Mapped[int] = mapped_column(
        BigInteger, ForeignKey("cases.id", ondelete="RESTRICT"), nullable=False
    )
    original_filename: Mapped[str] = mapped_column(Text, nullable=False)
    evidence_type: Mapped[str] = mapped_column(String(64), nullable=False)
    # sha256 stored lowercase-hex (validated at ingest, Layer 2); indexed for
    # dedup / integrity lookups (R2).
    sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    size_bytes: Mapped[int] = mapped_column(BigInteger, nullable=False)
    storage_uri: Mapped[str] = mapped_column(Text, nullable=False)
    # The exact WORM object VERSION acquired, pinned at ingest. get_verified_copy
    # retrieves this immutable version — "the object I analysed is the object I
    # acquired" — so a later tampering version can never reach the analysis path.
    # Nullable at the DB level; always populated for newly ingested rows.
    storage_version_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    acquired_at: Mapped[datetime] = mapped_column(UtcDateTime, nullable=False)
    acquired_at_original_tz: Mapped[str] = mapped_column(String(64), nullable=False)
    acquired_by: Mapped[str] = mapped_column(String(255), nullable=False)
    source_description: Mapped[str | None] = mapped_column(Text, nullable=True)
    # The timezone the evidence's own internal clock ran in (e.g. a disk image's
    # local zone), distinct from the acquisition-timestamp companion above.
    # Not always known at ingest, hence nullable.
    original_timezone: Mapped[str | None] = mapped_column(String(64), nullable=True)

    __table_args__ = (Index("ix_evidence_sha256", "sha256"),)


class Entity(Base):
    """A normalized identifier observed within a case (mirrors contract Entity)."""

    __tablename__ = "entities"

    id: Mapped[int] = mapped_column(BigInteger, Identity(), primary_key=True)
    case_id: Mapped[int] = mapped_column(
        BigInteger, ForeignKey("cases.id", ondelete="RESTRICT"), nullable=False
    )
    entity_type: Mapped[str] = mapped_column(String(64), nullable=False)
    value: Mapped[str] = mapped_column(Text, nullable=False)
    normalized_value: Mapped[str] = mapped_column(Text, nullable=False)
    first_seen: Mapped[datetime] = mapped_column(UtcDateTime, nullable=False)
    first_seen_original_tz: Mapped[str] = mapped_column(String(64), nullable=False)
    last_seen: Mapped[datetime] = mapped_column(UtcDateTime, nullable=False)
    last_seen_original_tz: Mapped[str] = mapped_column(String(64), nullable=False)
    source_module: Mapped[str] = mapped_column(String(255), nullable=False)
    attributes: Mapped[dict[str, Any]] = mapped_column(
        JSONB, nullable=False, default=dict, server_default=text("'{}'::jsonb")
    )
    confidence: Mapped[float | None] = mapped_column(Float, nullable=True)

    __table_args__ = (
        UniqueConstraint(
            "case_id",
            "entity_type",
            "normalized_value",
            name="uq_entities_case_type_normalized",
        ),
        Index("ix_entities_case_normalized", "case_id", "normalized_value"),
        CheckConstraint(_NULLABLE_CONFIDENCE, name="ck_entities_confidence_range"),
    )


class Relationship(Base):
    """A directed, evidence-backed edge between two entities (contract Relationship)."""

    __tablename__ = "relationships"

    id: Mapped[int] = mapped_column(BigInteger, Identity(), primary_key=True)
    case_id: Mapped[int] = mapped_column(
        BigInteger, ForeignKey("cases.id", ondelete="RESTRICT"), nullable=False
    )
    source_entity_id: Mapped[int] = mapped_column(
        BigInteger, ForeignKey("entities.id", ondelete="RESTRICT"), nullable=False
    )
    target_entity_id: Mapped[int] = mapped_column(
        BigInteger, ForeignKey("entities.id", ondelete="RESTRICT"), nullable=False
    )
    rel_type: Mapped[str] = mapped_column(String(64), nullable=False)
    observed_at: Mapped[datetime] = mapped_column(UtcDateTime, nullable=False)
    observed_at_original_tz: Mapped[str] = mapped_column(String(64), nullable=False)
    source_module: Mapped[str] = mapped_column(String(255), nullable=False)
    # Provenance is mandatory: every edge cites the evidence it derives from.
    evidence_id: Mapped[int] = mapped_column(
        BigInteger, ForeignKey("evidence.id", ondelete="RESTRICT"), nullable=False
    )
    confidence: Mapped[float | None] = mapped_column(Float, nullable=True)

    __table_args__ = (
        Index("ix_relationships_case_source", "case_id", "source_entity_id"),
        CheckConstraint(_NULLABLE_CONFIDENCE, name="ck_relationships_confidence_range"),
    )


class Finding(Base):
    """A CONFIRMED, human-readable finding (R4). Never carries a confidence.

    Confirmed output only: this table has no ``confidence``,
    ``method_description``, or ``limitations`` column, so a probabilistic
    payload is physically unstorable here — it must go to
    :class:`ProbabilisticFinding`.
    """

    __tablename__ = "findings"

    id: Mapped[int] = mapped_column(BigInteger, Identity(), primary_key=True)
    case_id: Mapped[int] = mapped_column(
        BigInteger, ForeignKey("cases.id", ondelete="RESTRICT"), nullable=False
    )
    evidence_id: Mapped[int] = mapped_column(
        BigInteger, ForeignKey("evidence.id", ondelete="RESTRICT"), nullable=False
    )
    module_id: Mapped[str] = mapped_column(String(255), nullable=False)
    severity: Mapped[str] = mapped_column(String(32), nullable=False)
    title: Mapped[str] = mapped_column(Text, nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False)
    # Contract Finding.timestamp + its R8 companion: a finding has its own
    # observation time, independent of the cited evidence's acquisition time.
    # Named to match relationships.observed_at — Layer 4 merges findings and
    # relationships onto one timeline, so the column names must not diverge.
    observed_at: Mapped[datetime] = mapped_column(UtcDateTime, nullable=False)
    observed_at_original_tz: Mapped[str] = mapped_column(String(64), nullable=False)


class ProbabilisticFinding(Base):
    """A PROBABILISTIC finding — separate table, not a subtype or a flag (R4).

    Same shape as :class:`Finding` plus the mandatory reasoning fields, each
    guaranteed non-empty at the database level: an empty ``method_description``
    or ``limitations`` defeats R4 as thoroughly as a NULL would.
    """

    __tablename__ = "probabilistic_findings"

    id: Mapped[int] = mapped_column(BigInteger, Identity(), primary_key=True)
    case_id: Mapped[int] = mapped_column(
        BigInteger, ForeignKey("cases.id", ondelete="RESTRICT"), nullable=False
    )
    evidence_id: Mapped[int] = mapped_column(
        BigInteger, ForeignKey("evidence.id", ondelete="RESTRICT"), nullable=False
    )
    module_id: Mapped[str] = mapped_column(String(255), nullable=False)
    severity: Mapped[str] = mapped_column(String(32), nullable=False)
    title: Mapped[str] = mapped_column(Text, nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False)
    observed_at: Mapped[datetime] = mapped_column(UtcDateTime, nullable=False)
    observed_at_original_tz: Mapped[str] = mapped_column(String(64), nullable=False)
    confidence: Mapped[float] = mapped_column(Float, nullable=False)
    method_description: Mapped[str] = mapped_column(Text, nullable=False)
    limitations: Mapped[str] = mapped_column(Text, nullable=False)

    __table_args__ = (
        CheckConstraint(
            "confidence >= 0 AND confidence <= 1",
            name="ck_probabilistic_findings_confidence_range",
        ),
        CheckConstraint(
            "length(btrim(method_description)) > 0",
            name="ck_probabilistic_findings_method_not_blank",
        ),
        CheckConstraint(
            "length(btrim(limitations)) > 0",
            name="ck_probabilistic_findings_limitations_not_blank",
        ),
    )


class AiSuggestion(Base):
    """Advisory AI output (R6). Isolated table; enters a report only on approval.

    Every suggestion must cite at least one piece of evidence — a citation-free
    AI output is unstorable — and any non-``pending`` row must record who
    reviewed it and when. An AI suggestion is ALWAYS probabilistic and machine-
    inferred (R4/R6): ``output_type`` is CHECKed to ``'probabilistic'`` and
    ``machine_inferred`` to ``true``, so a confirmed or human-attributed AI row is
    physically unstorable. ``provider``/``model_name``/``model_version`` name the
    backend that produced it, and ``reasoning`` records the model's stated
    reasoning (it is a guess, shown as such — never a fact).
    """

    __tablename__ = "ai_suggestions"

    id: Mapped[int] = mapped_column(BigInteger, Identity(), primary_key=True)
    case_id: Mapped[int] = mapped_column(
        BigInteger, ForeignKey("cases.id", ondelete="RESTRICT"), nullable=False
    )
    prompt_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    output_text: Mapped[str] = mapped_column(Text, nullable=False)
    # Array of evidence ids. Postgres cannot FK-constrain array elements, so
    # element existence is validated by the AI layer; the cardinality floor is
    # enforced here (R6).
    cited_evidence_ids: Mapped[list[int]] = mapped_column(ARRAY(BigInteger), nullable=False)
    # The model backend that produced this suggestion (e.g. "groq", "ollama") and its identity.
    provider: Mapped[str] = mapped_column(String(64), nullable=False, server_default="")
    model_name: Mapped[str] = mapped_column(String(255), nullable=False)
    model_version: Mapped[str] = mapped_column(String(255), nullable=False)
    # R4: an AI suggestion is always probabilistic (a confirmed AI row is unstorable).
    output_type: Mapped[str] = mapped_column(
        String(16), nullable=False, server_default="probabilistic"
    )
    # R6: always machine-inferred — a human-attributed AI row is unstorable.
    machine_inferred: Mapped[bool] = mapped_column(
        Boolean, nullable=False, server_default=text("true")
    )
    # The model's stated reasoning (Boundary 4): shown as an AI guess, never as fact.
    reasoning: Mapped[str] = mapped_column(Text, nullable=False, server_default="")
    created_at: Mapped[datetime] = mapped_column(UtcDateTime, nullable=False)
    status: Mapped[str] = mapped_column(String(16), nullable=False)
    reviewed_by: Mapped[str | None] = mapped_column(String(255), nullable=True)
    reviewed_at: Mapped[datetime | None] = mapped_column(UtcDateTime, nullable=True)

    __table_args__ = (
        CheckConstraint(
            "cardinality(cited_evidence_ids) >= 1",
            name="ck_ai_suggestions_citations_nonempty",
        ),
        CheckConstraint(
            "status IN ('pending', 'accepted', 'rejected')",
            name="ck_ai_suggestions_status_valid",
        ),
        CheckConstraint(
            "status = 'pending' OR (reviewed_by IS NOT NULL AND reviewed_at IS NOT NULL)",
            name="ck_ai_suggestions_reviewer_when_decided",
        ),
        CheckConstraint(
            "output_type = 'probabilistic'",
            name="ck_ai_suggestions_output_type_probabilistic",
        ),
        CheckConstraint(
            "machine_inferred = true",
            name="ck_ai_suggestions_machine_inferred_true",
        ),
    )
