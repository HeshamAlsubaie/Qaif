"""DB-free tests for POST /cases/{case_id}/evidence (add-to-case) — the role gate, actor
attribution, the 404-missing-case guard, and request validation.

The successful add (intel-snapshot seal + ACQUIRED custody + probabilistic entity/finding) is
inherently DB-bound and lives in ``test_add_to_case_integration.py``. What is proven here WITHOUT a
database is everything refused BEFORE any sealing: the Investigator-only gate (Viewer/no-role → 403,
nothing written), the actor resolution (a collection cannot be anonymous → 422), the missing-case
guard (404 before any write), and Pydantic validation of the request body.
"""

from __future__ import annotations

from modules.api.tests.support import build_rows, make_client

# ONE source's result object (as from POST /lookup) — the single finding to collect.
_LOOKUP_RESULT = {
    "source": "VirusTotal",
    "family": "reputation",
    "queried_value": "evil.example",
    "status": "ok",
    "timestamp": "2026-08-29T09:15:00+00:00",
}
_VALID_BODY = {
    "indicator": "evil.example",
    "detected_type": "domain",
    "lookup_result": _LOOKUP_RESULT,
    "lookup_performed_at": "2026-08-29T09:15:00+00:00",
    "actor": "analyst.hesham",
}


# -- Investigator-only gate (Viewer/no-role → 403, nothing written) ----------


def test_viewer_cannot_add_to_case_403_and_writes_nothing() -> None:
    """A Viewer adding to a case is refused with 403 BEFORE any write — nothing added/committed."""
    case, rows = build_rows()
    client, _, writer = make_client(case=case, rows=rows, role="Viewer")
    resp = client.post("/cases/42/evidence", json=_VALID_BODY)
    assert resp.status_code == 403
    assert "Investigator role" in resp.json()["detail"]
    assert writer.added == []
    assert writer.committed == 0


def test_no_role_header_fails_closed_to_viewer_403_on_add() -> None:
    """No x-qaif-role header → fail closed to Viewer → 403 on the write (nothing written)."""
    case, rows = build_rows()
    client, _, writer = make_client(case=case, rows=rows, role=None)
    resp = client.post("/cases/42/evidence", json=_VALID_BODY)
    assert resp.status_code == 403
    assert writer.committed == 0


# -- actor attribution (a collection cannot be anonymous) --------------------


def test_add_without_actor_is_422_cannot_be_anonymous() -> None:
    """Investigator role but NO resolvable actor (no field/header, no configured identity) → a clean
    422: collecting evidence cannot be anonymous. make_client's default config sets ONLY the
    approver identity, so nothing resolves the actor."""
    case, rows = build_rows()
    client, _, writer = make_client(case=case, rows=rows)  # Investigator role, no actor anywhere
    body = {**_VALID_BODY}
    del body["actor"]
    resp = client.post("/cases/42/evidence", json=body)
    assert resp.status_code == 422
    detail = resp.json()["detail"]
    assert "anonymous" in detail
    assert writer.committed == 0


# -- missing case → 404 (collect only into a case you opened) ----------------


def test_add_to_nonexistent_case_is_404_and_writes_nothing() -> None:
    """Adding to a case that does not exist is a clean 404 (the case-existence check fires before
    any sealing) — nothing is written."""
    case, rows = build_rows()
    client, _, writer = make_client(case=case, rows=rows)
    resp = client.post("/cases/9999/evidence", json=_VALID_BODY)
    assert resp.status_code == 404
    assert writer.added == []
    assert writer.committed == 0


# -- request validation (Pydantic 422 before the handler) --------------------


def test_missing_lookup_result_is_422() -> None:
    case, rows = build_rows()
    client, _, writer = make_client(case=case, rows=rows)
    body = {**_VALID_BODY}
    del body["lookup_result"]
    resp = client.post("/cases/42/evidence", json=body)
    assert resp.status_code == 422
    assert writer.committed == 0


def test_missing_indicator_is_422() -> None:
    case, rows = build_rows()
    client, _, writer = make_client(case=case, rows=rows)
    body = {**_VALID_BODY}
    del body["indicator"]
    resp = client.post("/cases/42/evidence", json=body)
    assert resp.status_code == 422
    assert writer.committed == 0


# -- the existing GET manifest still works on the same path ------------------


def test_get_evidence_manifest_still_works_on_the_same_path() -> None:
    """Adding the POST must not disturb the GET: the evidence manifest still lists the seeded case's
    evidence (same path, different verb)."""
    case, rows = build_rows()
    client, _, _ = make_client(case=case, rows=rows)
    resp = client.get("/cases/42/evidence")
    assert resp.status_code == 200
    body = resp.json()
    assert body["case_id"] == 42
    assert len(body["evidence"]) == 1  # the one seeded evidence row
    assert len(body["evidence"][0]["sha256"]) == 64
