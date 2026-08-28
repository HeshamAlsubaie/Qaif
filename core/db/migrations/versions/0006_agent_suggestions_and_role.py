"""AI shadow-agent suggestion markers + the SELECT-only agent role (R4/R5/R6)

Revision ID: 0006_agent_suggestions_and_role
Revises: 0005_runtime_role_grants
Create Date: 2026-08-29

The Layer-5 shadow agent (``agent.shadow``) is advisory only. This migration makes its two
constitutional guarantees PHYSICAL, not merely application-enforced:

* **R4/R6 on ``ai_suggestions``** — the table gains ``provider`` (which model backend produced the
  suggestion), ``output_type`` (CHECKed to ``'probabilistic'`` — a confirmed AI suggestion is
  physically unstorable), ``machine_inferred`` (CHECKed ``true`` — a non-AI row is unstorable), and
  ``reasoning`` (the model's stated reasoning). Combined with the existing ``status`` (pending =
  awaits human review) and the ``cited_evidence_ids >= 1`` citation floor, an AI output is
  structurally an unverified, human-review-gated, evidence-cited suggestion — never a fact.

* **R5 — the ``qaif_agent`` role** (deferred from Prompt 5.1) is created NOLOGIN and granted the
  *least* privilege the agent needs: SELECT on the case read tables, SELECT + INSERT (never
  UPDATE/DELETE) on ``ai_suggestions`` only. It CANNOT write evidence, entities, relationships,
  findings, custody, or audit. "Read-only on the case, insert-only on suggestions" enforced at the
  database privilege level, so a code bug (or prompt injection) can never mutate the case — the
  privilege, not application logic, is the guarantee (R5).

No credential appears here (R7): this manages columns + privileges. The role's LOGIN password is
provisioned separately from the environment/secret manager.
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0006_agent_suggestions_and_role"
down_revision: str | None = "0005_runtime_role_grants"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_AGENT_ROLE = "qaif_agent"

# The read tables the agent may SELECT (it summarizes the case from these). It gets NO write on any
# of them. ai_suggestions is handled separately (SELECT + INSERT only).
_AGENT_READ_TABLES = (
    "cases",
    "evidence",
    "entities",
    "relationships",
    "findings",
    "probabilistic_findings",
    "ai_suggestions",
)


def upgrade() -> None:
    # -- R4/R6 markers on ai_suggestions -----------------------------------
    op.add_column(
        "ai_suggestions",
        sa.Column("provider", sa.String(length=64), nullable=False, server_default=""),
    )
    op.add_column(
        "ai_suggestions",
        sa.Column(
            "output_type", sa.String(length=16), nullable=False, server_default="probabilistic"
        ),
    )
    op.add_column(
        "ai_suggestions",
        sa.Column("machine_inferred", sa.Boolean(), nullable=False, server_default=sa.text("true")),
    )
    op.add_column(
        "ai_suggestions",
        sa.Column("reasoning", sa.Text(), nullable=False, server_default=""),
    )
    # An AI suggestion is ALWAYS probabilistic and ALWAYS machine-inferred — enforce it in the DB so
    # a confirmed or human-attributed AI row can never be written (R4/R6).
    op.create_check_constraint(
        "ck_ai_suggestions_output_type_probabilistic",
        "ai_suggestions",
        "output_type = 'probabilistic'",
    )
    op.create_check_constraint(
        "ck_ai_suggestions_machine_inferred_true",
        "ai_suggestions",
        "machine_inferred = true",
    )

    # -- R5: the SELECT-only agent role ------------------------------------
    op.execute(
        f"""
        DO $$
        BEGIN
            IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '{_AGENT_ROLE}') THEN
                CREATE ROLE {_AGENT_ROLE} NOLOGIN;
            END IF;
        END
        $$;
        """
    )
    op.execute(f"GRANT USAGE ON SCHEMA public TO {_AGENT_ROLE}")
    for table in _AGENT_READ_TABLES:
        # SELECT only — the agent reads the case, it never mutates it (R5).
        op.execute(f"GRANT SELECT ON {table} TO {_AGENT_ROLE}")
    # ai_suggestions is the ONLY table the agent may write, and only by INSERT (R6): no UPDATE
    # (cannot flip a suggestion to accepted) and no DELETE (cannot erase its own trail).
    op.execute(f"GRANT INSERT ON ai_suggestions TO {_AGENT_ROLE}")
    # USAGE on sequences confers nextval only (never table mutation) — needed for the identity id.
    op.execute(f"GRANT USAGE ON ALL SEQUENCES IN SCHEMA public TO {_AGENT_ROLE}")


def downgrade() -> None:
    op.execute(f"REVOKE USAGE ON ALL SEQUENCES IN SCHEMA public FROM {_AGENT_ROLE}")
    op.execute(f"REVOKE INSERT ON ai_suggestions FROM {_AGENT_ROLE}")
    for table in _AGENT_READ_TABLES:
        op.execute(f"REVOKE SELECT ON {table} FROM {_AGENT_ROLE}")
    op.execute(f"REVOKE USAGE ON SCHEMA public FROM {_AGENT_ROLE}")
    # The role is cluster-global; like qaif_app it is intentionally NOT dropped here.
    op.drop_constraint("ck_ai_suggestions_machine_inferred_true", "ai_suggestions")
    op.drop_constraint("ck_ai_suggestions_output_type_probabilistic", "ai_suggestions")
    op.drop_column("ai_suggestions", "reasoning")
    op.drop_column("ai_suggestions", "machine_inferred")
    op.drop_column("ai_suggestions", "output_type")
    op.drop_column("ai_suggestions", "provider")
