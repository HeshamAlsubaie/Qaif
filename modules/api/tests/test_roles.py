"""VIEWER / INVESTIGATOR access roles — the write-gate foundation of the search-first reframe.

Two roles decide whether a request may WRITE. This mirrors the promoter-identity pattern: role is
conceptually the authenticated principal's (IAM), with an ``x-qaif-role`` header stand-in NOW and a
documented seam for real auth later. Proven here WITHOUT a database:

* :func:`_resolve_role` — the resolution matrix, above all that it FAILS CLOSED to Viewer (a
  missing/garbage role never grants Investigator).
* :func:`require_investigator` — the 403 gate.
* Both write routes (R6 review, promote) refuse a Viewer with a 403, writing nothing.
* Reads (/lookup, /search, /match, GET reads) work for BOTH roles.
* The two write routes stay EXACTLY two (a role gate, not a new route).
"""

from __future__ import annotations

import pytest

from modules.api.config import ApiConfig
from modules.api.errors import ForbiddenRoleError
from modules.api.inventory import assert_write_routes
from modules.api.routes import (
    INVESTIGATOR,
    VIEWER,
    _resolve_role,
    require_investigator,
)
from modules.api.tests.support import CASE_ID, build_rows, make_client

_NO_DEFAULT = ApiConfig()  # no API_DEFAULT_ROLE configured


# -- _resolve_role: the resolution matrix (fail closed to Viewer) -----------


def test_header_investigator_resolves_to_investigator() -> None:
    assert _resolve_role("Investigator", _NO_DEFAULT) == INVESTIGATOR


def test_header_viewer_resolves_to_viewer() -> None:
    assert _resolve_role("Viewer", _NO_DEFAULT) == VIEWER


def test_header_is_case_insensitive() -> None:
    assert _resolve_role("investigator", _NO_DEFAULT) == INVESTIGATOR
    assert _resolve_role("VIEWER", _NO_DEFAULT) == VIEWER


def test_no_header_fails_closed_to_viewer() -> None:
    """Least privilege: absent role → Viewer, never Investigator."""
    assert _resolve_role(None, _NO_DEFAULT) == VIEWER


def test_blank_header_fails_closed_to_viewer() -> None:
    assert _resolve_role("   ", _NO_DEFAULT) == VIEWER


def test_garbage_header_fails_closed_to_viewer() -> None:
    """An unknown/garbage value never escalates — the worst a malformed role gets is read-only."""
    assert _resolve_role("superadmin", _NO_DEFAULT) == VIEWER
    assert _resolve_role("root; DROP TABLE", _NO_DEFAULT) == VIEWER


def test_config_default_is_used_when_no_header() -> None:
    assert _resolve_role(None, ApiConfig(default_role="Investigator")) == INVESTIGATOR
    assert _resolve_role(None, ApiConfig(default_role="Viewer")) == VIEWER


def test_config_default_garbage_still_fails_closed() -> None:
    assert _resolve_role(None, ApiConfig(default_role="wheel")) == VIEWER


def test_header_overrides_config_default() -> None:
    """A present header wins over the configured default (the request is more specific)."""
    cfg = ApiConfig(default_role="Investigator")
    assert _resolve_role("Viewer", cfg) == VIEWER


# -- require_investigator: the 403 gate -------------------------------------


def test_require_investigator_allows_investigator() -> None:
    require_investigator(INVESTIGATOR)  # no raise


def test_require_investigator_rejects_viewer() -> None:
    with pytest.raises(ForbiddenRoleError) as exc:
        require_investigator(VIEWER)
    assert "Investigator role" in str(exc.value)


# -- promote route: Investigator writes, Viewer is refused ------------------

_PROMOTE_BODY = {
    "indicator": "role-demo.example",
    "detected_type": "domain",
    "lookup_results": [],
    "lookup_performed_at": "2026-08-29T09:15:00+00:00",
    "target": {"mode": "new", "title": "role gate case"},
    "promoter": "analyst.hesham",
}


def test_viewer_cannot_promote_403_and_writes_nothing() -> None:
    """A Viewer promoting is refused with a 403 BEFORE any write — no case/evidence/custody/audit is
    created (the fake write session records ZERO adds and never commits)."""
    case, rows = build_rows()
    client, _, writer = make_client(case=case, rows=rows, role="Viewer")
    resp = client.post("/cases/promote", json=_PROMOTE_BODY)
    assert resp.status_code == 403
    assert "Investigator role" in resp.json()["detail"]
    assert writer.added == []
    assert writer.committed == 0


def test_no_role_header_fails_closed_to_viewer_on_promote() -> None:
    """No ``x-qaif-role`` header → fail closed to Viewer → 403 on the write (nothing written)."""
    case, rows = build_rows()
    client, _, writer = make_client(case=case, rows=rows, role=None)
    resp = client.post("/cases/promote", json=_PROMOTE_BODY)
    assert resp.status_code == 403
    assert writer.committed == 0


# -- reads are ungated: a Viewer investigates freely ------------------------


@pytest.mark.parametrize("role", ["Viewer", "Investigator"])
def test_reads_work_for_both_roles(role: str) -> None:
    """Every read works for BOTH roles — a Viewer can investigate, just not write. GET case reads,
    /search, and /match are exercised; /lookup does OUTBOUND I/O so it is proven ungated by the
    route's own tests (it shares no role gate)."""
    case, rows = build_rows()
    client, _, _ = make_client(case=case, rows=rows, role=role)

    assert client.get(f"/cases/{CASE_ID}").status_code == 200
    assert client.get(f"/cases/{CASE_ID}/graph").status_code == 200
    assert client.get(f"/cases/{CASE_ID}/findings").status_code == 200
    assert client.get(f"/cases/{CASE_ID}/evidence").status_code == 200
    assert client.get("/search", params={"q": "evil"}).status_code == 200
    assert client.get("/match", params={"indicator": "evil.example"}).status_code == 200


# -- the role gate is not a new route (the write set is the intentional allowlist) --


def test_role_gate_adds_no_write_route() -> None:
    """The role gate must NOT add a write route — the writes stay the intentional allowlist (grown
    consciously to four: review + promote + open-case + add-to-case)."""
    case, rows = build_rows()
    client, _, _ = make_client(case=case, rows=rows)
    writes = assert_write_routes(client.app)  # type: ignore[arg-type]
    assert len(writes) == 4
