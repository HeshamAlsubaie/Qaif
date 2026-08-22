"""chain of custody table (evidence acquisition origin, R10)

Revision ID: 0002_chain_of_custody
Revises: 0001_initial_schema
Create Date: 2026-08-22

Adds the append-only custody log. NOTE: the database-level append-only trigger
(no UPDATE/DELETE, R3) is added by a later migration (Prompt 1.3); this migration
creates the table only.
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0002_chain_of_custody"
down_revision: str | None = "0001_initial_schema"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "chain_of_custody",
        sa.Column("id", sa.BigInteger(), sa.Identity(always=False), primary_key=True),
        sa.Column("case_id", sa.BigInteger(), nullable=False),
        sa.Column("evidence_id", sa.BigInteger(), nullable=False),
        sa.Column("action", sa.String(length=32), nullable=False),
        sa.Column("actor", sa.String(length=255), nullable=False),
        sa.Column("recorded_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("details", sa.Text(), nullable=True),
        sa.ForeignKeyConstraint(
            ["case_id"],
            ["cases.id"],
            name="fk_chain_of_custody_case_id_cases",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["evidence_id"],
            ["evidence.id"],
            name="fk_chain_of_custody_evidence_id_evidence",
            ondelete="RESTRICT",
        ),
    )
    op.create_index("ix_chain_of_custody_evidence", "chain_of_custody", ["evidence_id"])


def downgrade() -> None:
    op.drop_index("ix_chain_of_custody_evidence", table_name="chain_of_custody")
    op.drop_table("chain_of_custody")
