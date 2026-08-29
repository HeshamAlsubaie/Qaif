"""Fake-session unit tests for cross-case EXACT match (GET /match).

Two things are proven WITHOUT a database:
  1. the RESPONSE SHAPE — indicator / normalized / detected_type / match_count / per-entity hits
     with case context and R4 tier — and that the read is SELECT-only;
  2. the NORMALIZATION (the match KEY), which is pure Python: "EVIL.EXAMPLE" and "evil.example"
     collapse to the SAME key, while "evil.example.com" stays a DIFFERENT key — so an exact ``=``
     compare can never false-positive one against the other.

The fake ``scalars`` ignores the WHERE clause (it returns the seeded rows for a model regardless of
the filter), so it CANNOT prove the ``=`` equality itself — that PostgreSQL behaviour (evil.example
matches, evil.example.com does NOT) is proven against real Postgres in the integration test.
"""

from __future__ import annotations

from core.db.models import Entity
from modules.api.inventory import route_inventory, state_changing_routes

from .support import CASE_ID, build_rows, make_client

# A public, well-known value (the empty-string SHA-256 that seed case 700001 stores) — not a secret.
_HASH = (
    "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"  # pragma: allowlist secret
)


def _client():
    case, rows = build_rows()
    return make_client(case=case, rows=rows)


# -- normalization: the match KEY (pure; independent of DB rows) --------------


def test_match_normalizes_casing_variant_to_the_same_key() -> None:
    """A casing variant collapses to the stored key: EVIL.EXAMPLE -> evil.example, type domain."""
    client, _, _ = _client()
    body = client.get("/match", params={"indicator": "EVIL.EXAMPLE"}).json()
    assert body["normalized"] == "evil.example"
    assert body["detected_type"] == "domain"


def test_near_miss_has_a_DISTINCT_key_no_false_positive() -> None:
    """The no-false-positive proof at the KEY level: a near-miss normalizes to its OWN, different
    key, so an exact ``=`` on "evil.example" can never catch "evil.example.com" / "notevil.example".
    """
    client, _, _ = _client()
    assert client.get("/match", params={"indicator": "evil.example"}).json()["normalized"] == (
        "evil.example"
    )
    assert client.get("/match", params={"indicator": "evil.example.com"}).json()["normalized"] == (
        "evil.example.com"
    )
    assert client.get("/match", params={"indicator": "notevil.example"}).json()["normalized"] == (
        "notevil.example"
    )


def test_hash_and_cve_normalization() -> None:
    """A hash lower-cases (type file_hash); a CVE upper-cases (type cve) — same key as the store."""
    client, _, _ = _client()
    up = client.get("/match", params={"indicator": _HASH.upper()}).json()
    assert up["normalized"] == _HASH  # lower-cased to the stored form
    assert up["detected_type"] == "file_hash"

    cve = client.get("/match", params={"indicator": "cve-2021-44228"}).json()
    assert cve["normalized"] == "CVE-2021-44228"  # upper-cased
    assert cve["detected_type"] == "cve"


def test_unknown_indicator_is_best_effort_not_a_crash() -> None:
    """An unrecognized form still gets a trim+lower key and detected_type null — a clean 200."""
    client, _, _ = _client()
    resp = client.get("/match", params={"indicator": "  Some Random Thing  "})
    assert resp.status_code == 200
    body = resp.json()
    assert body["normalized"] == "some random thing"
    assert body["detected_type"] is None


# -- shape + tier + case context ---------------------------------------------


def test_match_shape_carries_tier_and_case_context() -> None:
    """Each hit names its case and carries the entity's R4 tier (confirmed vs probabilistic).

    (The fake returns the seeded entities regardless of the WHERE clause, so this asserts the
    per-hit SHAPE/mapping — the exact ``=`` filtering is proven in the integration test.)
    """
    client, _, _ = _client()
    body = client.get("/match", params={"indicator": "evil.example"}).json()

    assert body["indicator"] == "evil.example"
    assert body["match_count"] == len(body["matches"]) == 2
    by_id = {m["entity_id"]: m for m in body["matches"]}
    # entity 100 = a confirmed Domain; entity 101 = a probabilistic IP (from build_rows()).
    assert by_id[100]["entity_type"] == "Domain"
    assert by_id[100]["tier"] == "confirmed"
    assert by_id[101]["tier"] == "probabilistic"
    for m in body["matches"]:
        assert m["case_id"] == CASE_ID
        assert m["case_title"] == "api unit case"
        assert m["matched_value"] and m["normalized_value"]


def test_match_empty_case_is_a_clean_zero() -> None:
    """A store with no matching entities returns match_count 0 and an empty list — never a 500."""
    case, rows = build_rows()
    rows[Entity] = []
    client, reader, _ = make_client(case=case, rows=rows)
    body = client.get("/match", params={"indicator": "evil.example"}).json()
    assert body["match_count"] == 0
    assert body["matches"] == []
    assert reader.writes_attempted == 0


def test_match_is_select_only() -> None:
    """The read never attempts a write (R5)."""
    client, reader, writer = _client()
    client.get("/match", params={"indicator": "evil.example"})
    assert reader.writes_attempted == 0
    assert writer.committed == 0
    assert writer.added == []


# -- write-route invariant ---------------------------------------------------


def test_match_is_not_a_write_route() -> None:
    """GET /match is a read: it does NOT join the intentional writes (review/promote/open/add)."""
    client, _, _ = _client()
    app = client.app

    writes = {r.path for r in state_changing_routes(app)}
    assert writes == {
        "/cases/{case_id}/suggestions/{suggestion_id}/review",
        "/cases/promote",
        "/cases",
        "/cases/{case_id}/evidence",
    }

    match_routes = [r for r in route_inventory(app) if r.path == "/match"]
    assert len(match_routes) == 1
    assert match_routes[0].state_changing is False
    assert match_routes[0].methods == ("GET",)
