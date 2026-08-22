"""grant the runtime application role its least-privilege working set (R3/R5)

Revision ID: 0005_runtime_role_grants
Revises: 0004_custody_chain_audit
Create Date: 2026-08-22

Migration ``0004`` created ``qaif_app`` and locked down the append-only tables
(SELECT + INSERT only on ``chain_of_custody`` and ``audit_log``). This migration
gives ``qaif_app`` the privileges it needs to run the platform *as a non-owner*,
so the running system genuinely operates under least privilege rather than as the
schema owner:

* full DML (SELECT / INSERT / UPDATE / DELETE) on the non-append-only tables; and
* USAGE on sequences.

The custody and audit restrictions from ``0004`` are left EXACTLY as they are —
they are deliberately not in the list below, so their SELECT + INSERT-only grant
(and the UPDATE/DELETE/TRUNCATE revocation) stands untouched. Grants are made
per-table on an explicit allowlist, never ``ON ALL TABLES``, precisely so a blanket
grant can never silently hand the append-only tables back their mutation rights.
A future non-append-only table must add its own grant in its own migration.

Role split (see docs/ENVIRONMENT.md):
  * owner (``POSTGRES_USER``)  — runs migrations only.
  * ``qaif_app``              — the application runtime role (this migration).
  * agent role (Prompt 5.1)  — read-only, SELECT only (R5), added later.

No credential appears here (R7): this migration manages *privileges*. The role's
LOGIN password is provisioned separately from the environment/secret manager.
"""

from __future__ import annotations

from collections.abc import Sequence

from alembic import op

revision: str = "0005_runtime_role_grants"
down_revision: str | None = "0004_custody_chain_audit"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_APP_ROLE = "qaif_app"

# Non-append-only tables the runtime role operates on with full DML. The
# append-only tables (chain_of_custody, audit_log) are intentionally ABSENT:
# their 0004 grant (SELECT + INSERT only) is the whole point and must not widen.
_DML_TABLES = (
    "cases",
    "evidence",
    "entities",
    "relationships",
    "findings",
    "probabilistic_findings",
    "ai_suggestions",
)


def upgrade() -> None:
    for table in _DML_TABLES:
        op.execute(f"GRANT SELECT, INSERT, UPDATE, DELETE ON {table} TO {_APP_ROLE}")
    # Sequence USAGE for completeness/future-proofing. Note: USAGE on a sequence
    # confers nextval/currval only — never any table-level UPDATE/DELETE — so this
    # cannot weaken the append-only guarantee even for the custody/audit identity
    # sequences it happens to touch.
    op.execute(f"GRANT USAGE ON ALL SEQUENCES IN SCHEMA public TO {_APP_ROLE}")


def downgrade() -> None:
    op.execute(f"REVOKE USAGE ON ALL SEQUENCES IN SCHEMA public FROM {_APP_ROLE}")
    for table in _DML_TABLES:
        op.execute(f"REVOKE SELECT, INSERT, UPDATE, DELETE ON {table} FROM {_APP_ROLE}")
