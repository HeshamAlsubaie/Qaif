"""Error handling: clean 404/422, and a generic 500 that never leaks internals."""

from __future__ import annotations

from modules.api.config import ApiConfig
from modules.api.tests.support import CASE_ID, build_rows, make_client


def test_unknown_case_is_404_everywhere() -> None:
    case, rows = build_rows()
    client, _, _ = make_client(case=case, rows=rows)
    for suffix in (
        "",
        "/graph",
        "/timeline",
        "/evidence",
        "/findings",
        "/correlations",
        "/suggestions",
        "/report",
    ):
        resp = client.get(f"/cases/777{suffix}")
        assert resp.status_code == 404, suffix
        assert resp.json()["detail"]


def test_bad_review_body_is_422() -> None:
    case, rows = build_rows()
    client, _, _ = make_client(case=case, rows=rows)
    # invalid decision enum
    assert (
        client.post(
            f"/cases/{CASE_ID}/suggestions/300/review",
            json={"decision": "maybe", "approver": "x"},
        ).status_code
        == 422
    )
    # missing decision entirely
    assert (
        client.post(f"/cases/{CASE_ID}/suggestions/300/review", json={"approver": "x"}).status_code
        == 422
    )
    # unknown extra field (extra='forbid')
    assert (
        client.post(
            f"/cases/{CASE_ID}/suggestions/300/review",
            json={"decision": "approved", "approver": "x", "promote_into_case": True},
        ).status_code
        == 422
    )


def test_non_integer_ids_are_422() -> None:
    case, rows = build_rows()
    client, _, _ = make_client(case=case, rows=rows)
    assert client.get("/cases/not-a-number").status_code == 422


def test_missing_approver_without_config_is_422() -> None:
    case, rows = build_rows()
    client, _, _ = make_client(case=case, rows=rows, config=ApiConfig(approver_identity=None))
    resp = client.post(f"/cases/{CASE_ID}/suggestions/300/review", json={"decision": "approved"})
    assert resp.status_code == 422
    assert "approver" in resp.json()["detail"].lower()


def test_internal_error_returns_generic_500_without_leaking() -> None:
    case, rows = build_rows()

    class _Boom:
        description = "boom"

        def read(self, case_id):
            raise RuntimeError("connection string postgres://secret@host leaked")

    client, _, _ = make_client(case=case, rows=rows, correlation_source=_Boom())
    resp = client.get(f"/cases/{CASE_ID}/correlations")
    assert resp.status_code == 500
    assert resp.json() == {"detail": "internal server error"}
    assert "secret" not in resp.text
