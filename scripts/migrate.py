"""Apply database migrations to head (glue, not domain logic).

Loads the local ``.env`` and runs ``alembic upgrade head`` in-process. Migrations run as the
database OWNER (``DATABASE_URL``) — never the least-privilege runtime role — because they create
roles, install the append-only custody/audit enforcement, and grant privileges (0004/0005/0006).

This is the same schema every path expects; keeping the invocation here (``make migrate``) means the
owner connection is always sourced the same way.
"""

from __future__ import annotations

from alembic import command
from alembic.config import Config

from scripts._env import load_env


def main() -> int:
    """Load ``.env`` (for ``DATABASE_URL``) and upgrade the schema to head."""
    load_env()
    config = Config("alembic.ini")
    command.upgrade(config, "head")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
