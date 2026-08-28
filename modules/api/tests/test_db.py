"""The read-only guard and session-provisioning helpers (defense in depth over R5)."""

from __future__ import annotations

from types import SimpleNamespace

import pytest
from sqlalchemy import event
from sqlalchemy.orm import Session, sessionmaker

from modules.api.db import (
    _forbid_flush,
    attach_read_only_guard,
    open_read_session,
    open_write_session,
    read_session_dependency,
    write_session_dependency,
)
from modules.api.errors import ReadOnlyViolationError


class _PendingSession:
    def __init__(self, new=(), dirty=(), deleted=()) -> None:
        self.new = list(new)
        self.dirty = list(dirty)
        self.deleted = list(deleted)


def test_forbid_flush_allows_a_clean_session() -> None:
    _forbid_flush(_PendingSession(), None, None)  # no pending changes → returns silently


def test_forbid_flush_raises_on_pending_write() -> None:
    with pytest.raises(ReadOnlyViolationError):
        _forbid_flush(_PendingSession(new=[object()]), None, None)
    with pytest.raises(ReadOnlyViolationError):
        _forbid_flush(_PendingSession(dirty=[object()]), None, None)
    with pytest.raises(ReadOnlyViolationError):
        _forbid_flush(_PendingSession(deleted=[object()]), None, None)


def test_attach_read_only_guard_registers_the_event() -> None:
    session = Session()  # unbound is fine for event registration
    returned = attach_read_only_guard(session)
    assert returned is session
    assert event.contains(session, "before_flush", _forbid_flush)
    session.close()


def test_open_read_session_yields_guarded_autoflush_off_and_closes() -> None:
    factory = sessionmaker()  # unbound
    gen = open_read_session(factory)
    session = next(gen)
    assert isinstance(session, Session)
    assert session.autoflush is False
    assert event.contains(session, "before_flush", _forbid_flush)
    # exhaust the generator to trigger the finally (rollback + close)
    with pytest.raises(StopIteration):
        next(gen)


def test_open_write_session_rolls_back_on_error() -> None:
    factory = sessionmaker()
    gen = open_write_session(factory)
    next(gen)
    # An error inside the request must roll back (and still close) — no partial write survives.
    with pytest.raises(ValueError):
        gen.throw(ValueError("boom"))


def test_read_and_write_dependencies_pull_factories_from_app_state() -> None:
    read_factory = sessionmaker()
    write_factory = sessionmaker()
    request = SimpleNamespace(
        app=SimpleNamespace(
            state=SimpleNamespace(
                read_session_factory=read_factory, write_session_factory=write_factory
            )
        )
    )
    read_gen = read_session_dependency(request)  # type: ignore[arg-type]
    assert isinstance(next(read_gen), Session)
    read_gen.close()
    write_gen = write_session_dependency(request)  # type: ignore[arg-type]
    assert isinstance(next(write_gen), Session)
    write_gen.close()
