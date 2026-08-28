"""Enable LOGIN for the least-privilege database roles (local dev bootstrap, glue).

The migrations create ``qaif_app`` and ``qaif_agent`` as **NOLOGIN**, no-password roles and grant
them exactly their privileges (0004/0005/0006). That split is deliberate: privileges are managed by
migrations, but a role cannot be *used* until a login is provisioned — in production by the secret
manager, and here, for local dev, by this one bootstrap step. It is the same
``ALTER ROLE ... WITH LOGIN PASSWORD`` the test-suite performs in ``tests/conftest.py``.

This script ONLY sets LOGIN + the password read from the environment (R7). It never grants a
privilege, never touches the append-only custody/audit enforcement, and never weakens a §2 rule —
it closes the gap that otherwise leaves the API's SELECT-only read path (``qaif_app``) unable to
connect, which has broken reads before.

Roles are provisioned from their connection URLs: ``APP_DATABASE_URL`` (required) and, when set,
``AGENT_DATABASE_URL`` (optional — only needed to run the Layer-5 shadow agent). The owner
connection (``DATABASE_URL``) performs the ``ALTER ROLE``.
"""

from __future__ import annotations

import os
import sys
from dataclasses import dataclass

from sqlalchemy import text
from sqlalchemy.engine import make_url

from core.db.session import engine_from_url
from scripts._env import load_env


@dataclass(frozen=True)
class RoleSpec:
    """A role to provisionally enable, identified by the env var holding its connection URL."""

    label: str
    url_env: str
    required: bool


_ROLES: tuple[RoleSpec, ...] = (
    RoleSpec("application runtime role", "APP_DATABASE_URL", required=True),
    RoleSpec("read-only AI agent role", "AGENT_DATABASE_URL", required=False),
)


def _err(message: str) -> None:
    print(message, file=sys.stderr)  # noqa: T201 — operator-facing diagnostic


def _out(message: str) -> None:
    print(message)  # noqa: T201 — operator-facing output


def _provision_one(owner_url: str, role: str, password: str) -> None:
    """``ALTER ROLE <role> WITH LOGIN PASSWORD <password>`` over the owner connection (idempotent).

    Identifiers/literals are quoted directly because DDL utility statements take no bind params;
    both are escaped by doubling their quote character (the same approach the test bootstrap uses).
    """
    quoted_role = '"' + role.replace('"', '""') + '"'
    quoted_pw = "'" + password.replace("'", "''") + "'"
    engine = engine_from_url(owner_url)
    try:
        with engine.begin() as conn:
            conn.exec_driver_sql(f"ALTER ROLE {quoted_role} WITH LOGIN PASSWORD {quoted_pw}")
    finally:
        engine.dispose()


def _verify_login(role_url: str) -> str:
    """Connect AS the freshly-provisioned role and return ``current_user`` — proof login works."""
    engine = engine_from_url(role_url)
    try:
        with engine.connect() as conn:
            current = conn.execute(text("SELECT current_user")).scalar_one()
    finally:
        engine.dispose()
    return str(current)


def main() -> int:
    """Provision LOGIN for each configured role; verify each can connect. Returns a shell code."""
    load_env()

    owner_url = os.environ.get("DATABASE_URL")
    if not owner_url:
        _err("DATABASE_URL (the owner connection) is required to provision roles — it is unset.")
        return 2

    provisioned = 0
    for spec in _ROLES:
        url = os.environ.get(spec.url_env)
        if not url:
            if spec.required:
                _err(f"{spec.url_env} is required but unset (needed for the {spec.label}).")
                return 2
            _out(f"  skip  {spec.label}: {spec.url_env} unset (optional).")
            continue

        parsed = make_url(url)
        role = parsed.username or ""
        password = parsed.password or ""
        if not role or not password:
            _err(f"{spec.url_env} must include a username and password to provision its role.")
            return 2

        _provision_one(owner_url, role, password)
        who = _verify_login(url)
        _out(f"  ok    {spec.label}: role '{role}' can now LOGIN (verified as '{who}').")
        provisioned += 1

    _out(f"done — {provisioned} role(s) provisioned.")
    _out("Migrations own privileges; this step only enabled login.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
