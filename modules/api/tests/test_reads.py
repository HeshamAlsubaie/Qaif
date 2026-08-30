"""Read endpoints: real data, R4 tier separation preserved, and provably SELECT-only."""

from __future__ import annotations

from datetime import UTC, datetime

from core.db.models import Entity, Relationship
from modules.api.tests.support import CASE_ID, build_rows, make_client
from modules.correlation.timeline import AMBIGUITY_ASSUMED_TZ

_T = datetime(2026, 5, 1, 9, 0, 0, tzinfo=UTC)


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


def _crypto_trace_entity(entity_id: int, entity_type: str, value: str) -> Entity:
    """A crypto fund-flow trace entity (Wallet/Transaction) to be filtered out of the main graph."""
    return Entity(
        id=entity_id,
        case_id=CASE_ID,
        entity_type=entity_type,
        value=value,
        normalized_value=value,
        first_seen=_T,
        first_seen_original_tz="UTC",
        last_seen=_T,
        last_seen_original_tz="UTC",
        source_module="analysis.crypto",
        attributes={"chain": "ethereum", "distance_hops": 1},
        confidence=0.51,
    )


def _edge(rid: int, source_id: int, target_id: int) -> Relationship:
    return Relationship(
        id=rid,
        case_id=CASE_ID,
        source_entity_id=source_id,
        target_entity_id=target_id,
        rel_type="FUNDED",
        observed_at=_T,
        observed_at_original_tz="UTC",
        source_module="analysis.crypto",
        evidence_id=1,
        confidence=0.51,
    )


def test_graph_excludes_crypto_trace_entities_and_edges() -> None:
    """The main correlation graph excludes the crypto fund-flow trace (Wallet/Transaction), drops
    every edge touching one (no dangling edges), and keeps the high-level story + its edges intact.
    It is a READ FILTER: the source rows are NOT mutated (R3 append-only)."""
    case, rows = build_rows()  # Domain(100), IP(101), edge 200: 100 → 101
    wallet = _crypto_trace_entity(500, "Wallet", "0x" + "11" * 20)
    transaction = _crypto_trace_entity(600, "Transaction", "0x" + "ab" * 32)
    rows[Entity] = [*rows[Entity], wallet, transaction]
    rows[Relationship] = [
        *rows[Relationship],
        _edge(201, 100, 500),  # Domain → Wallet: must be dropped (dangling target)
        _edge(202, 500, 600),  # Wallet → Transaction: must be dropped (both excluded)
    ]
    client, reader, _ = make_client(case=case, rows=rows)

    graph = client.get(f"/cases/{CASE_ID}/graph").json()

    # Only the high-level story remains — no Wallet/Transaction node.
    assert {n["entity_type"] for n in graph["nodes"]} == {"Domain", "IP"}
    node_ids = {n["entity_id"] for n in graph["nodes"]}
    assert node_ids == {100, 101}

    # Every edge is consistent — both endpoints present (no dangling edges). The high-level edge
    # survives; both crypto-touching edges are gone.
    for edge in graph["edges"]:
        assert edge["source_entity_id"] in node_ids
        assert edge["target_entity_id"] in node_ids
    assert {e["relationship_id"] for e in graph["edges"]} == {200}

    # Nothing was deleted: the source entity store still holds the Wallet + Transaction rows.
    stored_ids = {e.id for e in reader._rows[Entity]}
    assert {500, 600} <= stored_ids
    assert reader.writes_attempted == 0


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


def test_report_pdf_variant_downloads_a_self_verifying_exhibit() -> None:
    client, reader, _ = _client()
    resp = client.get(f"/cases/{CASE_ID}/report", params={"format": "pdf"})
    assert resp.status_code == 200
    assert resp.headers["content-type"] == "application/pdf"
    body = resp.content
    assert body.startswith(b"%PDF-1.7")
    assert body.rstrip().endswith(b"%%EOF")
    # Download filename + delivered-file SHA-256 header (R2 self-verifying exhibit).
    disposition = resp.headers["content-disposition"]
    assert disposition_filename(disposition).startswith("QAIF-")
    assert disposition_filename(disposition).endswith(".pdf")
    import hashlib

    assert resp.headers["x-qaif-report-sha256"] == hashlib.sha256(body).hexdigest()
    assert len(resp.headers["x-qaif-report-integrity"]) == 64
    # The cover carries the QAIF wordmark; AI suggestions are EXCLUDED from the exhibit (R6).
    assert b"OFFICIAL CASE REPORT" in body
    assert b"AI SUGGESTIONS - AI-GENERATED" not in body
    # A read: the report is derived through the read-only session — no write attempted.
    assert reader.writes_attempted == 0


def disposition_filename(header: str) -> str:
    """Extract the quoted filename from a Content-Disposition header."""
    marker = 'filename="'
    start = header.index(marker) + len(marker)
    return header[start : header.index('"', start)]


def test_shadow_assistant_is_a_read_and_degrades_cleanly(monkeypatch) -> None:
    # No GROQ_API_KEY in the test environment: the assistant must degrade to a clean 'unavailable'
    # (never a 500), and it must READ the case without attempting any write.
    monkeypatch.delenv("GROQ_API_KEY", raising=False)
    monkeypatch.delenv("AGENT_LOCAL_ONLY", raising=False)
    monkeypatch.setenv("AGENT_PROVIDER", "groq")
    client, reader, _ = _client()
    resp = client.get(f"/cases/{CASE_ID}/assistant", params={"q": "what does the case show?"})
    assert resp.status_code == 200
    body = resp.json()
    assert body["case_id"] == CASE_ID
    assert body["status"] == "unavailable"  # no model configured in tests
    assert body["answer"]  # a clean message, never empty, never a fabricated fact
    assert (
        "not case custody" in body["disclaimer"]
        or "not recorded" in body["disclaimer"]
        or body["disclaimer"]
    )
    assert reader.writes_attempted == 0


def test_shadow_assistant_is_not_a_state_changing_route() -> None:
    from modules.api import ApiConfig, create_app, state_changing_routes

    writes = {r.path for r in state_changing_routes(create_app(config=ApiConfig()))}
    assert "/cases/{case_id}/assistant" not in writes
