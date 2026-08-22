"""The initial migration applies cleanly to an empty DB and downgrades cleanly.

Runs on a throwaway database so it never disturbs the shared migrated schema the
constraint tests use. ``temp_database`` and ``alembic_config`` are injected as
fixtures (see conftest) rather than imported.
"""

from __future__ import annotations

from collections.abc import Callable
from contextlib import AbstractContextManager

from alembic import command
from alembic.config import Config
from alembic.script import ScriptDirectory
from sqlalchemy import inspect, text

from core.db.session import engine_from_url

EXPECTED_TABLES = {
    "cases",
    "evidence",
    "entities",
    "relationships",
    "findings",
    "probabilistic_findings",
    "ai_suggestions",
}


def test_migration_upgrades_and_downgrades_cleanly(
    db_url: str,
    temp_database: Callable[[str, str], AbstractContextManager[str]],
    alembic_config: Callable[[str], Config],
) -> None:
    with temp_database(db_url, "qaif_migration_probe") as url:
        cfg = alembic_config(url)

        command.upgrade(cfg, "head")
        engine = engine_from_url(url)
        tables = set(inspect(engine).get_table_names())
        assert tables >= EXPECTED_TABLES
        engine.dispose()

        command.downgrade(cfg, "base")
        engine = engine_from_url(url)
        remaining = set(inspect(engine).get_table_names()) - {"alembic_version"}
        assert remaining == set(), f"downgrade left tables behind: {sorted(remaining)}"
        engine.dispose()


def test_migration_is_idempotent_head_after_downgrade(
    db_url: str,
    temp_database: Callable[[str, str], AbstractContextManager[str]],
    alembic_config: Callable[[str], Config],
) -> None:
    # up -> down -> up must succeed (no orphaned types/constraints block re-apply).
    with temp_database(db_url, "qaif_migration_probe2") as url:
        cfg = alembic_config(url)
        expected_head = ScriptDirectory.from_config(cfg).get_current_head()
        command.upgrade(cfg, "head")
        command.downgrade(cfg, "base")
        command.upgrade(cfg, "head")
        engine = engine_from_url(url)
        with engine.connect() as conn:
            version = conn.execute(text("SELECT version_num FROM alembic_version")).scalar_one()
        engine.dispose()
        assert version == expected_head
