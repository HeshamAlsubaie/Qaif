"""Engine and session helpers (connection plumbing only — no storage logic).

The engine forces the session ``TimeZone`` to UTC so ``timestamptz`` values are
handled deterministically end-to-end (R8); :class:`core.db.types.UtcDateTime`
also normalizes on read, so results are UTC regardless.

Two runtime roles, never merged (see docs/ENVIRONMENT.md):

* :func:`database_url` (``DATABASE_URL``) — the **owner** connection, used to run
  migrations. Nothing at runtime should use it for ordinary reads/writes.
* :func:`app_database_url` (``APP_DATABASE_URL``) — the **application** connection,
  a least-privilege role (``qaif_app``) that cannot mutate the append-only custody
  or audit tables. The running platform connects with this.

Keeping them distinct is what makes R5's read-only agent role meaningful: a
privilege restriction only proves something if the runtime genuinely connects as
the restricted role rather than as the owner.
"""

from __future__ import annotations

import os

from sqlalchemy import create_engine
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session, sessionmaker


def engine_from_url(url: str) -> Engine:
    """Create an :class:`Engine` for *url* with the server timezone pinned to UTC."""
    return create_engine(url, connect_args={"options": "-c timezone=utc"}, future=True)


def session_factory(engine: Engine) -> sessionmaker[Session]:
    """Return a configured :class:`sessionmaker` bound to *engine*."""
    return sessionmaker(bind=engine, expire_on_commit=False)


def database_url() -> str | None:
    """The **owner** database URL from the environment (migrations only).

    Never hardcoded (R7). This is the privileged connection; the application
    proper should use :func:`app_database_url` instead.
    """
    return os.environ.get("DATABASE_URL")


def app_database_url() -> str | None:
    """The **application** (runtime) database URL from the environment (R7).

    The least-privilege ``qaif_app`` role: full DML on ordinary tables, but no
    UPDATE/DELETE on the append-only custody and audit tables. This is the
    connection the running platform uses; migrations use :func:`database_url`.
    """
    return os.environ.get("APP_DATABASE_URL")
