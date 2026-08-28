"""Database plumbing for the API: a guarded SELECT-only read path + the single write path.

Two session provisioning helpers, kept apart on purpose (defense in depth over R5):

* :func:`open_read_session` yields a session with autoflush disabled and a ``before_flush`` guard
  attached — if any read endpoint (or a future edit) ever leaves a pending INSERT/UPDATE/DELETE,
  the flush RAISES instead of silently writing. The read path is expected to touch nothing; the
  guard makes "expected" enforceable, not merely documented.
* :func:`open_write_session` yields an ordinary session for the ONE write endpoint (suggestion
  review), which must ``UPDATE`` a suggestion status and ``INSERT`` one audit row.

The FastAPI dependencies pull their session *factories* from ``app.state`` so tests can inject a
factory bound to a rolled-back transaction (real Postgres) or a fake session, without the app ever
opening its own connection.
"""

from __future__ import annotations

from collections.abc import Iterator

from sqlalchemy import event
from sqlalchemy.orm import Session, sessionmaker
from starlette.requests import Request

from .errors import ReadOnlyViolationError


def _forbid_flush(session: Session, flush_context: object, instances: object) -> None:
    """A ``before_flush`` hook: refuse to persist anything on a read-path session (R5)."""
    if session.new or session.dirty or session.deleted:
        raise ReadOnlyViolationError(
            "the read path attempted a database write (new/dirty/deleted objects present) — "
            "read endpoints are SELECT-only"
        )


def attach_read_only_guard(session: Session) -> Session:
    """Attach the ``before_flush`` write-refusal guard to *session* and return it."""
    event.listen(session, "before_flush", _forbid_flush)
    return session


def open_read_session(factory: sessionmaker[Session]) -> Iterator[Session]:
    """Yield a guarded, autoflush-off read session; roll back and close on exit.

    The rollback is a no-op for a clean read (nothing pending) and a safety net otherwise; it
    guarantees a read request can never leave a transaction that commits a write.
    """
    session = factory()
    session.autoflush = False
    attach_read_only_guard(session)
    try:
        yield session
    finally:
        session.rollback()
        session.close()


def open_write_session(factory: sessionmaker[Session]) -> Iterator[Session]:
    """Yield a write session for the single review endpoint; roll back on error, always close.

    The endpoint commits explicitly on success. If it raises before committing, the ``finally``
    rollback ensures no partial write (e.g. a status change without its audit row) survives.
    """
    session = factory()
    try:
        yield session
    except Exception:
        session.rollback()
        raise
    finally:
        session.close()


def read_session_dependency(request: Request) -> Iterator[Session]:
    """FastAPI dependency: a guarded read session from the app's read factory."""
    factory: sessionmaker[Session] = request.app.state.read_session_factory
    yield from open_read_session(factory)


def write_session_dependency(request: Request) -> Iterator[Session]:
    """FastAPI dependency: a write session from the app's write factory (review endpoint only)."""
    factory: sessionmaker[Session] = request.app.state.write_session_factory
    yield from open_write_session(factory)
