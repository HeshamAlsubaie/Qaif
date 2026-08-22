"""pin the acquired WORM object version on evidence

Revision ID: 0003_evidence_storage_version
Revises: 0002_chain_of_custody
Create Date: 2026-08-22

Adds evidence.storage_version_id: the exact object-lock version acquired at
ingest, so get_verified_copy retrieves that immutable version rather than the
current one. Nullable at the DB level (existing rows predate the column and
non-ingest inserts may omit it); ingestion always populates it for new rows.
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0003_evidence_storage_version"
down_revision: str | None = "0002_chain_of_custody"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column(
        "evidence",
        sa.Column("storage_version_id", sa.String(length=128), nullable=True),
    )


def downgrade() -> None:
    op.drop_column("evidence", "storage_version_id")
