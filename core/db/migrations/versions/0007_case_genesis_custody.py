"""case-genesis custody: allow chain_of_custody.evidence_id to be NULL

Revision ID: 0007_case_genesis_custody
Revises: 0006_agent_suggestions_and_role
Create Date: 2026-08-29

Part 3b of the search-first reframe adds ``POST /cases`` — opening an EMPTY,
attributed case container, the boundary where investigation-under-custody begins.
That genesis is itself an attributable custody event ("who opened this, when, why"),
so it is written to ``chain_of_custody`` via the same hash-linked, append-only
mechanism as evidence custody — but there is no evidence yet.

The custody chain was strictly per-evidence (``evidence_id NOT NULL``, genesis hash
bound to the evidence id). This migration relaxes ``evidence_id`` to NULLABLE so a
case-genesis entry (``evidence_id IS NULL``) can be stored. Such an entry chains
against a DISTINCT per-case genesis (:func:`core.evidence.custody.case_genesis_prev_hash`),
so it can never be confused with an evidence entry, and every previously written
(evidence) entry's canonical bytes are unchanged — existing chains stay verifiable.

This is a column-nullability DDL change only; it does not touch the append-only
trigger or the UPDATE/DELETE/TRUNCATE revocations from migration 0004, which keep
protecting the table (including the new case-genesis rows). Downgrade re-imposes
NOT NULL and therefore requires that no case-genesis rows exist.
"""

from __future__ import annotations

from collections.abc import Sequence

from alembic import op

revision: str = "0007_case_genesis_custody"
down_revision: str | None = "0006_agent_suggestions_and_role"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.alter_column("chain_of_custody", "evidence_id", nullable=True)


def downgrade() -> None:
    # Re-imposes NOT NULL; fails if any case-genesis (evidence_id IS NULL) row exists,
    # which is correct — those rows cannot be represented under the old constraint.
    op.alter_column("chain_of_custody", "evidence_id", nullable=False)
