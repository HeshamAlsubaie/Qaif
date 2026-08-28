"""Read endpoints: real data, R4 tier separation preserved, and provably SELECT-only."""

from __future__ import annotations

from modules.api.tests.support import CASE_ID, build_rows, make_client
from modules.correlation.timeline import AMBIGUITY_ASSUMED_TZ


def _client():
    case, rows = build_rows()
    return make_client(case=case, rows=rows)


def test_case_header_and_counts() -> None:
    client, reader, _ = _client()
    body = client.get(f"/cases/{CASE_ID}").json()
    assert body["case_number"] == "CASE-42"
    assert body["counts"] == {
        "evidence": 1,
        "entities": 2,
        "relationships": 1,
        "confirmed_findings": 1,
        "probabilistic_findings": 1,
        "ai_suggestions": 2,
    }
    assert reader.writes_attempted == 0


def test_reads_are_select_only_no_write_attempted() -> None:
    client, reader, writer = _client()
    for path in (
        f"/cases/{CASE_ID}",
        f"/cases/{CASE_ID}/graph",
        f"/cases/{CASE_ID}/timeline",
        f"/cases/{CASE_ID}/evidence",
        f"/cases/{CASE_ID}/findings",
        f"/cases/{CASE_ID}/correlations",
        f"/cases/{CASE_ID}/suggestions",
        f"/cases/{CASE_ID}/report",
    ):
        assert client.get(path).status_code == 200
    # The read session never attempted a write and the write session never committed.
    assert reader.writes_attempted == 0
    assert writer.committed == 0
    assert writer.added == []


def test_graph_nodes_and_edges_each_carry_a_tier() -> None:
    client, _, _ = _client()
    graph = client.get(f"/cases/{CASE_ID}/graph").json()
    tiers = {n["entity_id"]: n["tier"] for n in graph["nodes"]}
    assert tiers[100] == "confirmed"  # confidence is None
    assert tiers[101] == "probabilistic"  # confidence set
    for node in graph["nodes"]:
        assert node["tier"] in {"confirmed", "probabilistic"}
        assert "cited_evidence_ids" in node
    for edge in graph["edges"]:
        assert edge["tier"] in {"confirmed", "probabilistic"}
        assert edge["evidence_id"] == 1  # evidence back-ref present


def test_findings_separated_by_tier_no_bleed() -> None:
    client, _, _ = _client()
    findings = client.get(f"/cases/{CASE_ID}/findings").json()
    confirmed_titles = {f["title"] for f in findings["confirmed"]}
    prob_titles = {f["title"] for f in findings["probabilistic"]}
    assert confirmed_titles == {"Known-bad C2 domain contacted"}
    assert prob_titles == {"Likely Conti-family sample"}
    # No probabilistic title bleeds into confirmed and vice versa.
    assert confirmed_titles.isdisjoint(prob_titles)
    # A confirmed finding never carries probabilistic-only fields populated.
    for f in findings["confirmed"]:
        assert f["confidence"] is None
        assert f["cited_evidence_ids"]  # each cites evidence
    for f in findings["probabilistic"]:
        assert f["confidence"] is not None
        assert f["method_description"] and f["limitations"]


def test_timeline_keeps_ambiguities() -> None:
    client, _, _ = _client()
    tl = client.get(f"/cases/{CASE_ID}/timeline").json()
    assert tl["events"], "timeline has events"
    kinds = {a["kind"] for a in tl["ambiguities"]}
    assert AMBIGUITY_ASSUMED_TZ in kinds  # the blank-tz entity surfaced, not stripped
    for amb in tl["ambiguities"]:
        assert 0.0 <= amb["confidence"] <= 1.0
        assert amb["method_description"] and amb["limitations"]


def test_evidence_manifest_has_sha256_and_ordered_custody() -> None:
    client, _, _ = _client()
    ev = client.get(f"/cases/{CASE_ID}/evidence").json()["evidence"]
    assert len(ev) == 1
    item = ev[0]
    assert len(item["sha256"]) == 64
    assert item["acquired_at_original_tz"] == "UTC"
    assert [c["sequence"] for c in item["custody_chain"]] == [0]
    # custody_verified is surfaced (canned hashes do not verify — recorded, never hidden).
    assert item["custody_verified"] is False
    assert item["custody_error"]


def test_suggestions_marked_ai_generated_and_unverified() -> None:
    client, _, _ = _client()
    body = client.get(f"/cases/{CASE_ID}/suggestions").json()
    assert "UNVERIFIED" in body["notice"] and "NOT EVIDENCE" in body["notice"]
    by_id = {s["suggestion_id"]: s for s in body["items"]}
    assert by_id[300]["ai_generated"] is True
    assert by_id[300]["unverified"] is True
    assert by_id[300]["awaiting_review"] is True and by_id[300]["status"] == "pending"
    assert by_id[301]["awaiting_review"] is False and by_id[301]["status"] == "accepted"


def test_suggestions_never_appear_in_findings() -> None:
    client, _, _ = _client()
    findings = client.get(f"/cases/{CASE_ID}/findings").json()
    titles = {f["title"] for f in findings["confirmed"] + findings["probabilistic"]}
    # The AI suggestion texts are their own resource — never merged into findings.
    assert "Pivot on the shared infrastructure." not in titles
    assert "Correlate with case 7." not in titles


def test_report_endpoint_returns_canonical_document_with_integrity_hash() -> None:
    client, reader, _ = _client()
    report = client.get(f"/cases/{CASE_ID}/report").json()
    assert report["report"]["case"]["case_id"] == CASE_ID
    assert len(report["integrity"]["hash"]) == 64
    # Confirmed vs probabilistic stay separated inside the report too.
    assert "confirmed" in report["report"]["findings"]
    assert "probabilistic" in report["report"]["findings"]
    assert reader.writes_attempted == 0
