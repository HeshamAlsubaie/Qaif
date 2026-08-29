"""The one write: the R6 review endpoint updates ONLY suggestion status + writes one audit row."""

from __future__ import annotations

from core.audit.models import AuditLog
from core.db.models import AiSuggestion
from modules.api.tests.support import CASE_ID, build_rows, make_client


def _client():
    case, rows = build_rows()
    return make_client(case=case, rows=rows), rows


def _suggestion(rows, sid):
    return next(s for s in rows[AiSuggestion] if s.id == sid)


def test_approve_updates_status_and_writes_one_audit_row() -> None:
    (client, reader, writer), rows = _client()
    resp = client.post(
        f"/cases/{CASE_ID}/suggestions/300/review",
        json={"decision": "approved", "approver": "lead.investigator", "note": "solid"},
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body == {
        "suggestion_id": 300,
        "case_id": CASE_ID,
        "decision": "approved",
        "status": "accepted",  # request 'approved' → DB 'accepted'
        "reviewed_by": "lead.investigator",
        "reviewed_at": body["reviewed_at"],
        "changed": True,
        "audit_recorded": True,
    }
    # ONLY the suggestion row mutated + exactly one audit row was added — nothing else.
    sug = _suggestion(rows, 300)
    assert sug.status == "accepted"
    assert sug.reviewed_by == "lead.investigator"
    assert sug.reviewed_at is not None
    assert [type(o).__name__ for o in writer.added] == ["AuditLog"]
    audit = writer.added[0]
    assert isinstance(audit, AuditLog)
    # R10 attribution carries the identity AND the access role that authorized the write.
    assert audit.actor == "lead.investigator (Investigator)"
    assert audit.target == "ai_suggestion:300"
    assert audit.case_id == CASE_ID
    assert "decision=approved" in (audit.details or "")
    assert writer.committed == 1


def test_reject_maps_to_rejected_status() -> None:
    (client, _, writer), rows = _client()
    resp = client.post(
        f"/cases/{CASE_ID}/suggestions/300/review",
        json={"decision": "rejected", "approver": "lead.investigator"},
    )
    assert resp.status_code == 200
    assert resp.json()["status"] == "rejected"
    assert _suggestion(rows, 300).status == "rejected"


def test_repeated_identical_decision_is_idempotent_no_new_audit() -> None:
    (client, _, writer), rows = _client()
    first = client.post(
        f"/cases/{CASE_ID}/suggestions/300/review",
        json={"decision": "approved", "approver": "lead.investigator"},
    )
    assert first.json()["changed"] is True
    second = client.post(
        f"/cases/{CASE_ID}/suggestions/300/review",
        json={"decision": "approved", "approver": "lead.investigator"},
    )
    body = second.json()
    assert body["changed"] is False
    assert body["audit_recorded"] is False
    # No second audit row, no second commit — a no-op re-review.
    assert len([o for o in writer.added if isinstance(o, AuditLog)]) == 1
    assert writer.committed == 1


def test_changing_the_decision_is_applied_and_audited() -> None:
    (client, _, writer), rows = _client()
    client.post(
        f"/cases/{CASE_ID}/suggestions/300/review",
        json={"decision": "approved", "approver": "lead.investigator"},
    )
    resp = client.post(
        f"/cases/{CASE_ID}/suggestions/300/review",
        json={"decision": "rejected", "approver": "lead.investigator"},
    )
    assert resp.json()["changed"] is True
    assert _suggestion(rows, 300).status == "rejected"
    assert len([o for o in writer.added if isinstance(o, AuditLog)]) == 2


def test_approver_falls_back_to_configured_identity() -> None:
    case, rows = build_rows()
    # make_client's default config sets approver_identity="config.approver".
    client, _, writer = make_client(case=case, rows=rows)
    resp = client.post(f"/cases/{CASE_ID}/suggestions/300/review", json={"decision": "approved"})
    assert resp.status_code == 200
    assert resp.json()["reviewed_by"] == "config.approver"


def test_unknown_suggestion_is_404() -> None:
    (client, _, _), _ = _client()
    resp = client.post(
        f"/cases/{CASE_ID}/suggestions/999/review",
        json={"decision": "approved", "approver": "x"},
    )
    assert resp.status_code == 404


def test_suggestion_from_another_case_is_404() -> None:
    (client, _, _), _ = _client()
    # suggestion 300 exists but under CASE_ID; asking under a different case id must not match.
    resp = client.post(
        "/cases/9999/suggestions/300/review",
        json={"decision": "approved", "approver": "x"},
    )
    assert resp.status_code == 404


def test_viewer_cannot_review_403_and_writes_nothing() -> None:
    """A Viewer hitting the R6 review write is refused with a 403 BEFORE any write — the suggestion
    is untouched and NO audit row is written (the role gate fires ahead of the service layer).

    Cross-cutting role RESOLUTION (fail-closed default, case-insensitivity, config default) and the
    reads-work-for-both-roles guarantee are proven in ``test_roles.py``."""
    case, rows = build_rows()
    client, _, writer = make_client(case=case, rows=rows, role="Viewer")
    resp = client.post(
        f"/cases/{CASE_ID}/suggestions/300/review",
        json={"decision": "approved", "approver": "lead.investigator"},
    )
    assert resp.status_code == 403
    assert "Investigator role" in resp.json()["detail"]
    # Nothing written: suggestion unchanged, no audit row, no commit.
    assert _suggestion(rows, 300).status == "pending"
    assert writer.added == []
    assert writer.committed == 0
