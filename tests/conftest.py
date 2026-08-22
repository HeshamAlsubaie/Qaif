"""Shared pytest fixtures, including the PostgreSQL-backed database fixtures.

The database tests require a real PostgreSQL 16 server (the `core` compose
profile) — SQLite does not enforce the CHECK constraints, ``ON DELETE RESTRICT``
semantics, arrays, or ``timestamptz`` behaviour this schema depends on, so a test
that passed under SQLite would prove nothing. If no database is reachable the DB
tests SKIP (they never silently pass): set ``QAIF_TEST_DATABASE_URL`` (or
``DATABASE_URL``) to a disposable database, of the form
``postgresql+psycopg://<user>:<password>@<host>:5432/qaif_test``.
"""

from __future__ import annotations

import os
import uuid
from collections.abc import Callable, Iterator
from contextlib import AbstractContextManager, contextmanager
from dataclasses import replace
from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config
from minio import Minio
from sqlalchemy import text
from sqlalchemy.engine import Engine, make_url
from sqlalchemy.orm import Session, sessionmaker

from core.db.session import engine_from_url, session_factory
from core.evidence.config import MinioConfig
from core.evidence.errors import EvidenceConfigError
from core.evidence.storage import EvidenceStore, client_from_config

REPO_ROOT = Path(__file__).resolve().parent.parent


def _resolve_url() -> str | None:
    return os.environ.get("QAIF_TEST_DATABASE_URL") or os.environ.get("DATABASE_URL")


def _resolve_app_url() -> str | None:
    return os.environ.get("QAIF_TEST_APP_DATABASE_URL") or os.environ.get("APP_DATABASE_URL")


def _alembic_config(url: str) -> Config:
    cfg = Config(str(REPO_ROOT / "alembic.ini"))
    cfg.set_main_option("sqlalchemy.url", url)
    return cfg


@pytest.fixture(scope="session")
def db_url() -> str:
    """A reachable PostgreSQL URL, or skip the whole DB test suite."""
    url = _resolve_url()
    if not url:
        pytest.skip(
            "no QAIF_TEST_DATABASE_URL/DATABASE_URL set; DB tests need the postgres:16 "
            "core container (SQLite cannot enforce this schema)"
        )
    safe = make_url(url).render_as_string(hide_password=True)
    try:
        engine = engine_from_url(url)
        with engine.connect() as conn:
            conn.execute(text("SELECT 1"))
        engine.dispose()
    except Exception as exc:  # noqa: BLE001 (surface any connect failure as a skip reason)
        pytest.skip(f"PostgreSQL not reachable at {safe}: {exc}")
    return url


@pytest.fixture(scope="session")
def migrated_engine(db_url: str) -> Iterator[Engine]:
    """A pristine, migrated database: drop the public schema, then upgrade head."""
    engine = engine_from_url(db_url)
    with engine.begin() as conn:
        conn.execute(text("DROP SCHEMA IF EXISTS public CASCADE"))
        conn.execute(text("CREATE SCHEMA public"))
    command.upgrade(_alembic_config(db_url), "head")
    yield engine
    engine.dispose()


@pytest.fixture(scope="session")
def app_db_url() -> str:
    """The runtime application role's URL (``qaif_app``), or skip.

    Distinct from :func:`db_url` (the owner): tests that must prove what the
    *running system* can do connect through this, not through the owner.
    """
    url = _resolve_app_url()
    if not url:
        pytest.skip(
            "no QAIF_TEST_APP_DATABASE_URL/APP_DATABASE_URL set; runtime-role tests need the "
            "least-privilege qaif_app connection"
        )
    return url


@pytest.fixture(scope="session")
def app_engine(migrated_engine: Engine, app_db_url: str) -> Iterator[Engine]:
    """An Engine bound as the runtime role ``qaif_app`` against the migrated schema.

    The role and its privileges are created by migrations (``0004``/``0005``); its
    LOGIN capability and password are NOT (a password is a secret, R7). Deployment
    provisions the login out of band from the secret manager — here we do the same
    from the env-supplied test password, using the owner connection. This mirrors
    production: migrations manage privileges, a bootstrap step enables login.
    """
    parsed = make_url(app_db_url)
    username = parsed.username or "qaif_app"
    password = parsed.password or ""
    # DDL utility statements take no bind params; quote the identifiers/literal.
    quoted_role = '"' + username.replace('"', '""') + '"'
    quoted_pw = "'" + password.replace("'", "''") + "'"
    with migrated_engine.begin() as conn:
        conn.exec_driver_sql(f"ALTER ROLE {quoted_role} WITH LOGIN PASSWORD {quoted_pw}")
    engine = engine_from_url(app_db_url)
    yield engine
    engine.dispose()


@pytest.fixture
def db_session(migrated_engine: Engine) -> Iterator[Session]:
    """A Session wrapped in a transaction that is rolled back after each test.

    ``join_transaction_mode="create_savepoint"`` means an expected failure (e.g.
    a CHECK violation, which internally rolls the session back) only unwinds to a
    SAVEPOINT, leaving the outer transaction intact for a clean teardown rollback.
    """
    connection = migrated_engine.connect()
    transaction = connection.begin()
    session = session_factory(migrated_engine)(
        bind=connection, join_transaction_mode="create_savepoint"
    )
    try:
        yield session
    finally:
        session.close()
        transaction.rollback()
        connection.close()


@contextmanager
def temporary_database(base_url: str, name: str) -> Iterator[str]:
    """Create a throwaway database *name*, yield its URL, and drop it after.

    Used by the migration up/down test so it never touches the shared migrated
    schema other tests rely on. Requires connecting to the maintenance
    ``postgres`` database with AUTOCOMMIT (CREATE/DROP DATABASE cannot run in a
    transaction).
    """
    url = make_url(base_url)
    # NB: str(URL) masks the password to '***'; render with the real password.
    admin_url = url.set(database="postgres").render_as_string(hide_password=False)
    target_url = url.set(database=name).render_as_string(hide_password=False)
    admin = engine_from_url(admin_url).execution_options(isolation_level="AUTOCOMMIT")
    try:
        with admin.connect() as conn:
            conn.execute(text(f'DROP DATABASE IF EXISTS "{name}" WITH (FORCE)'))
            conn.execute(text(f'CREATE DATABASE "{name}"'))
        yield target_url
    finally:
        with admin.connect() as conn:
            conn.execute(text(f'DROP DATABASE IF EXISTS "{name}" WITH (FORCE)'))
        admin.dispose()


# Exposed as fixtures so tests need not import this conftest as a module
# (``tests`` is not an importable package under the editable install).


@pytest.fixture
def alembic_config() -> Callable[[str], Config]:
    """Factory returning an Alembic Config pointed at a given database URL."""
    return _alembic_config


@pytest.fixture
def temp_database() -> Callable[[str, str], AbstractContextManager[str]]:
    """The :func:`temporary_database` context manager, injected as a fixture."""
    return temporary_database


# --- MinIO / evidence-store fixtures ---------------------------------------
#
# Tests run against the real MinIO container (core compose profile). A mocked
# object-lock proves nothing about object-lock, so if MinIO is unconfigured or
# unreachable these fixtures SKIP rather than pass.


@pytest.fixture(scope="session")
def minio_config() -> MinioConfig:
    """Resolved MinIO config, or skip if unconfigured/unreachable."""
    try:
        config = MinioConfig.from_env()
    except EvidenceConfigError as exc:
        pytest.skip(f"MinIO not configured (set MINIO_* env vars): {exc}")
    try:
        client_from_config(config).list_buckets()
    except Exception as exc:  # noqa: BLE001 (any connect failure -> skip reason)
        pytest.skip(f"MinIO not reachable at {config.endpoint}: {exc}")
    return config


@pytest.fixture(scope="session")
def committing_session_factory(app_engine: Engine) -> sessionmaker[Session]:
    """A committing session factory bound to the runtime role ``qaif_app``.

    This is the *application's* database access: ingestion and the evidence store
    run through it, so every ingest/storage test from here on exercises the real,
    least-privilege runtime role rather than owner privileges — a module that
    quietly needs more access than it should fails immediately, not at deployment.
    """
    return session_factory(app_engine)


@pytest.fixture
def raw_minio(minio_config: MinioConfig) -> Minio:
    """A low-level MinIO client, for simulating tampering/deletion in tests."""
    return client_from_config(minio_config)


@pytest.fixture
def make_store(
    minio_config: MinioConfig,
    committing_session_factory: sessionmaker[Session],
) -> Callable[..., EvidenceStore]:
    """Factory building an EvidenceStore on a fresh, uniquely-named bucket.

    The bucket base name comes from config (env, R7); a random suffix isolates
    each test. Locked buckets cannot be deleted while objects are retained, so
    cleanup is left to the container/volume teardown at end of session.
    """

    def _make(*, bucket: str | None = None, provision: bool = True) -> EvidenceStore:
        name = bucket or f"{minio_config.bucket}-{uuid.uuid4().hex[:10]}"
        config = replace(minio_config, bucket=name)
        store = EvidenceStore(client_from_config(config), config, committing_session_factory)
        if provision:
            store.provision()
        return store

    return _make


@pytest.fixture
def evidence_store(make_store: Callable[..., EvidenceStore]) -> EvidenceStore:
    """A provisioned EvidenceStore on a fresh locked bucket."""
    return make_store()
