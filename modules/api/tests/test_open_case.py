"""DB-free tests for POST /cases (open-case) — validation, the role gate, and opener attribution.

The successful open (case row + genesis custody entry + verify_case_chain) is inherently DB-bound
and lives in ``test_open_case_integration.py``. What is proven here WITHOUT a database is everything
that is refused BEFORE any write: the mandatory title/reason (422), the Investigator-only gate
(Viewer/no-role → 403, nothing written), and the opener-identity resolution (a case cannot be opened
anonymously). All of these raise ahead of ``service.open_case``, so no real session is needed.
"""

from __future__ import annotations

import pytest

from modules.api.config import ApiConfig
from modules.api.errors import OpenerRequiredError
from modules.api.routes import _resolve_opener
from modules.api.tests.support import build_rows, make_client

_VALID_BODY = {
    "title": "Suspicious beaconing on host-42",
    "reason": "triage a SOC alert",
    "opener": "analyst.hesham",
}


# -- _resolve_opener: mirrors the promoter resolver, own 'anonymous' error --


def test_resolve_opener_prefers_the_request_field() -> None:
    config = ApiConfig(promoter_identity="config.identity")
    assert _resolve_opener("body.opener", "header.actor", config) == "body.opener"


def test_resolve_opener_uses_the_header_when_no_field() -> None:
    config = ApiConfig(promoter_identity="config.identity")
    assert _resolve_opener(None, "header.actor", config) == "header.actor"


def test_resolve_opener_falls_back_to_configured_identity() -> None:
    assert (
        _resolve_opener(None, None, ApiConfig(promoter_identity="config.identity"))
        == "config.identity"
    )


def test_resolve_opener_ignores_blank_values() -> None:
    config = ApiConfig(promoter_identity="config.identity")
    assert _resolve_opener("   ", "  ", config) == "config.identity"


def test_resolve_opener_unattributable_raises_cannot_open_anonymously() -> None:
    """No opener anywhere (and no configured identity) → a case cannot be opened anonymously."""
    with pytest.raises(OpenerRequiredError) as exc:
        _resolve_opener(None, None, ApiConfig())
    message = str(exc.value)
    assert "anonymously" in message
    assert "opener" in message


# -- route: mandatory title + reason (422) ----------------------------------


def test_missing_title_is_422() -> None:
    case, rows = build_rows()
    client, _, writer = make_client(case=case, rows=rows)  # default Investigator role
    resp = client.post("/cases", json={"reason": "why", "opener": "analyst.hesham"})
    assert resp.status_code == 422
    assert writer.committed == 0


def test_blank_title_is_422() -> None:
    """A whitespace-only title is empty after stripping → 422 (never a blank case name)."""
    case, rows = build_rows()
    client, _, writer = make_client(case=case, rows=rows)
    resp = client.post("/cases", json={"title": "   ", "reason": "why", "opener": "analyst.hesham"})
    assert resp.status_code == 422
    assert writer.committed == 0


def test_missing_reason_is_422() -> None:
    """reason is MANDATORY (R10): an opening with no rationale is a forensic gap."""
    case, rows = build_rows()
    client, _, writer = make_client(case=case, rows=rows)
    resp = client.post("/cases", json={"title": "a case", "opener": "analyst.hesham"})
    assert resp.status_code == 422
    assert writer.committed == 0


def test_blank_reason_is_422() -> None:
    case, rows = build_rows()
    client, _, writer = make_client(case=case, rows=rows)
    resp = client.post(
        "/cases", json={"title": "a case", "reason": "   ", "opener": "analyst.hesham"}
    )
    assert resp.status_code == 422
    assert writer.committed == 0


# -- route: Investigator-only gate (Viewer/no-role → 403, nothing written) ---


def test_viewer_cannot_open_case_403_and_writes_nothing() -> None:
    """A Viewer opening a case is refused with 403 BEFORE any write — nothing added or committed."""
    case, rows = build_rows()
    client, _, writer = make_client(case=case, rows=rows, role="Viewer")
    resp = client.post("/cases", json=_VALID_BODY)
    assert resp.status_code == 403
    assert "Investigator role" in resp.json()["detail"]
    assert writer.added == []
    assert writer.committed == 0


def test_no_role_header_fails_closed_to_viewer_403_on_open_case() -> None:
    """No x-qaif-role header → fail closed to Viewer → 403 on the write (nothing written)."""
    case, rows = build_rows()
    client, _, writer = make_client(case=case, rows=rows, role=None)
    resp = client.post("/cases", json=_VALID_BODY)
    assert resp.status_code == 403
    assert writer.committed == 0


# -- route: unattributable opener (a case cannot be opened anonymously) ------


def test_open_case_without_opener_is_422_cannot_open_anonymously() -> None:
    """Investigator role but NO resolvable opener (no field/header, no configured identity) → a
    clean 422: a case cannot be opened anonymously. make_client's default config sets ONLY the
    approver identity, not a promoter/opener identity, so nothing resolves the opener."""
    case, rows = build_rows()
    client, _, writer = make_client(case=case, rows=rows)  # Investigator role, no opener anywhere
    resp = client.post("/cases", json={"title": "a case", "reason": "why"})
    assert resp.status_code == 422
    detail = resp.json()["detail"]
    assert "anonymously" in detail
    assert writer.committed == 0
