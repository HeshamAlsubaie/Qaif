"""custody hash-chain columns, audit log, and database-level append-only (R3/R10)

Revision ID: 0004_custody_chain_audit
Revises: 0003_evidence_storage_version
Create Date: 2026-08-22

This migration closes the append-only window left open by 0002. It:

1. Adds ``prev_hash`` / ``entry_hash`` to ``chain_of_custody`` for the
   tamper-evident hash chain (serialization defined in
   ``core.evidence.custody``). Both are NOT NULL.

   Phase-1 assumption: ``chain_of_custody`` is empty when this runs. The only
   rows that exist come from tests against a freshly-migrated database, and no
   deployment has occurred (0002 explicitly deferred enforcement and noted rows
   were still editable). Adding NOT NULL columns to a non-empty table therefore
   fails loudly — which is the forensically correct outcome: a chain that was
   never hash-linked at write time cannot be retroactively certified here, and we
   refuse to fabricate hashes that would bless un-chained history. Backfilling
   pre-existing custody rows, if a future deployment ever has any, is a deliberate
   data-migration decision, not a silent side effect of a schema change.

2. Creates the ``audit_log`` table (system-use record, R10) — a separate concern
   from custody, protected by the same append-only controls.

3. Enforces append-only (R3) at the DATABASE level on BOTH tables, with two
   independent controls:
     * a trigger that RAISES on UPDATE / DELETE / TRUNCATE, which fires for every
       role including the table owner and superusers; and
     * revocation of UPDATE / DELETE / TRUNCATE from the application role
       (``qaif_app``), so the role the application connects as cannot even attempt
       a mutation.
   Trigger and grant are independent: either alone would stop a mutation, and R3
   is important enough to hold both. The trigger is the universal backstop; the
   revoke is defence in depth that binds the role the application actually uses.

The application role ``qaif_app`` is created NOLOGIN here and granted only
SELECT + INSERT on the append-only tables. Giving it a login credential is a
deployment step handled by the secret manager (R7), never in source: production
either alters it to LOGIN with a managed password or grants a login role
membership in it.
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0004_custody_chain_audit"
down_revision: str | None = "0003_evidence_storage_version"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

# The role the application connects as. Named here so the append-only revoke binds
# the exact role the running platform uses. Cluster-global; created idempotently.
_APP_ROLE = "qaif_app"

# Tables that must be append-only (R3): custody (evidence handling) and audit
# (system use). Both get the trigger + revoke treatment.
_APPEND_ONLY_TABLES = ("chain_of_custody", "audit_log")

_FORBID_FN = "qaif_forbid_mutation"


def _create_trigger_function() -> None:
    op.execute(
        f"""
        CREATE OR REPLACE FUNCTION {_FORBID_FN}() RETURNS trigger
        LANGUAGE plpgsql AS $$
        BEGIN
            RAISE EXCEPTION
                'append-only violation: % on table % is forbidden (R3)',
                TG_OP, TG_TABLE_NAME
                USING ERRCODE = 'restrict_violation';
            RETURN NULL;  -- unreachable; RAISE aborts the statement
        END;
        $$;
        """
    )


def _install_append_only(table: str) -> None:
    # Row-level guard against UPDATE/DELETE, and a statement-level guard against
    # TRUNCATE (which does not fire row triggers). Both fire for the owner too.
    op.execute(
        f"""
        CREATE TRIGGER trg_{table}_no_update_delete
            BEFORE UPDATE OR DELETE ON {table}
            FOR EACH ROW EXECUTE FUNCTION {_FORBID_FN}();
        """
    )
    op.execute(
        f"""
        CREATE TRIGGER trg_{table}_no_truncate
            BEFORE TRUNCATE ON {table}
            FOR EACH STATEMENT EXECUTE FUNCTION {_FORBID_FN}();
        """
    )
    # Independent control: the application role may append and read, never mutate.
    op.execute(f"GRANT SELECT, INSERT ON {table} TO {_APP_ROLE}")
    op.execute(f"REVOKE UPDATE, DELETE, TRUNCATE ON {table} FROM {_APP_ROLE}")


def upgrade() -> None:
    # 1. Custody hash-chain columns (NOT NULL; see Phase-1 assumption above).
    op.add_column(
        "chain_of_custody",
        sa.Column("prev_hash", sa.String(length=64), nullable=False),
    )
    op.add_column(
        "chain_of_custody",
        sa.Column("entry_hash", sa.String(length=64), nullable=False),
    )

    # 2. Audit log (system-use record, R10) — separate table, separate concern.
    op.create_table(
        "audit_log",
        sa.Column("id", sa.BigInteger(), sa.Identity(always=False), primary_key=True),
        sa.Column("actor", sa.String(length=255), nullable=False),
        sa.Column("action", sa.String(length=128), nullable=False),
        sa.Column("target", sa.String(length=255), nullable=False),
        sa.Column("case_id", sa.BigInteger(), nullable=True),
        sa.Column("occurred_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("occurred_at_original_tz", sa.String(length=64), nullable=False),
        sa.Column("request_id", sa.String(length=128), nullable=True),
        sa.Column("ip_address", sa.String(length=45), nullable=True),
        sa.Column("details", sa.Text(), nullable=True),
        sa.ForeignKeyConstraint(
            ["case_id"],
            ["cases.id"],
            name="fk_audit_log_case_id_cases",
            ondelete="RESTRICT",
        ),
    )
    op.create_index("ix_audit_log_occurred_at", "audit_log", ["occurred_at"])
    op.create_index("ix_audit_log_case_id", "audit_log", ["case_id"])

    # 3. Application role + append-only enforcement on both tables.
    op.execute(
        f"""
        DO $$
        BEGIN
            IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '{_APP_ROLE}') THEN
                CREATE ROLE {_APP_ROLE} NOLOGIN;
            END IF;
        END
        $$;
        """
    )
    op.execute(f"GRANT USAGE ON SCHEMA public TO {_APP_ROLE}")
    _create_trigger_function()
    for table in _APPEND_ONLY_TABLES:
        _install_append_only(table)


def downgrade() -> None:
    for table in _APPEND_ONLY_TABLES:
        op.execute(f"DROP TRIGGER IF EXISTS trg_{table}_no_truncate ON {table}")
        op.execute(f"DROP TRIGGER IF EXISTS trg_{table}_no_update_delete ON {table}")
    op.execute(f"DROP FUNCTION IF EXISTS {_FORBID_FN}()")

    # Revoke the custody grants explicitly (audit_log grants vanish with the table).
    op.execute(f"REVOKE SELECT, INSERT ON chain_of_custody FROM {_APP_ROLE}")

    op.drop_index("ix_audit_log_case_id", table_name="audit_log")
    op.drop_index("ix_audit_log_occurred_at", table_name="audit_log")
    op.drop_table("audit_log")

    op.drop_column("chain_of_custody", "entry_hash")
    op.drop_column("chain_of_custody", "prev_hash")

    # The qaif_app role is intentionally NOT dropped: roles are cluster-global and
    # other databases in the cluster may depend on it. Removing the columns,
    # tables, triggers, and this database's grants is the reversible unit.
