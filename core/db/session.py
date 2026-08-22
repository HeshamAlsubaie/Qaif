"""Engine and session helpers (connection plumbing only — no storage logic).

The engine forces the session ``TimeZone`` to UTC so ``timestamptz`` values are
handled deterministically end-to-end (R8); :class:`core.db.types.UtcDateTime`
also normalizes on read, so results are UTC regardless.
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
    """The configured database URL from the environment, if any (never hardcoded)."""
    return os.environ.get("DATABASE_URL")
