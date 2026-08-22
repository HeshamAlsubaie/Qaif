"""Alembic migration environment for QAIF.

The database URL is resolved at runtime (never stored in source, R7): it is
taken from Alembic's ``sqlalchemy.url`` config option if set programmatically,
otherwise from ``DATABASE_URL`` or ``QAIF_TEST_DATABASE_URL`` in the
environment. Both model modules are imported so ``Base.metadata`` carries the
full schema (cases + db).
"""

from __future__ import annotations

import os
from logging.config import fileConfig

from alembic import context
from sqlalchemy import engine_from_config, pool

# Import order is irrelevant; all register tables on the shared metadata.
import core.audit.models  # noqa: F401  (registers the audit_log table)
import core.cases.models  # noqa: F401  (registers the cases table)
import core.db.models  # noqa: F401  (registers evidence/entities/... tables)
import core.evidence.models  # noqa: F401  (registers the chain_of_custody table)
from core.db.base import Base

config = context.config

if config.config_file_name is not None:
    fileConfig(config.config_file_name)

_url = (
    config.get_main_option("sqlalchemy.url")
    or os.environ.get("DATABASE_URL")
    or os.environ.get("QAIF_TEST_DATABASE_URL")
)
if _url:
    config.set_main_option("sqlalchemy.url", _url)

target_metadata = Base.metadata


def run_migrations_offline() -> None:
    """Emit SQL to a script without a live DBAPI connection."""
    context.configure(
        url=config.get_main_option("sqlalchemy.url"),
        target_metadata=target_metadata,
        literal_binds=True,
        dialect_opts={"paramstyle": "named"},
    )
    with context.begin_transaction():
        context.run_migrations()


def run_migrations_online() -> None:
    """Run migrations against a live database connection."""
    connectable = engine_from_config(
        config.get_section(config.config_ini_section, {}),
        prefix="sqlalchemy.",
        poolclass=pool.NullPool,
    )
    with connectable.connect() as connection:
        context.configure(connection=connection, target_metadata=target_metadata)
        with context.begin_transaction():
            context.run_migrations()


if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()
