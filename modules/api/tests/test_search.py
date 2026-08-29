"""Fake-session unit tests for cross-case search: grouping, R4 tier separation, R8 companions.

These prove the SHAPE of the response without a database (the fake ``scalars`` returns the seeded
rows for a model regardless of the WHERE clause, so it cannot verify ILIKE semantics). The
PostgreSQL-specific behaviour — a literal ``%`` matching only ``%``, and case-insensitive matching —
is proven against real Postgres in ``test_search_integration.py``.
"""

from __future__ import annotations

from datetime import UTC, datetime

from core.cases.models import Case
from core.db.models import Entity, Evidence, Finding, ProbabilisticFinding

from .support import make_client

_T0 = datetime(2026, 5, 1, 9, 0, 0, tzinfo=UTC)
_CASE_ID = 7


def _rows() -> dict[type, list[object]]:
    """One matching row per group: two entity tiers + both finding tiers, in their own tables."""
    case = Case(
        id=_CASE_ID,
        case_number="CASE-7",
        title="ransomware intrusion",
        status="open",
        classification="restricted",
        opened_at=_T0,
        opened_by="analyst.one",
        closed_at=None,
    )
    evidence = Evidence(
        id=1,
        case_id=_CASE_ID,
        original_filename="ransomware.pcap",
        evidence_type="pcap",
        sha256="a" * 64,
        size_bytes=2048,
        storage_uri="s3://bucket/ransomware.pcap",
        storage_version_id="ver-1",
        acquired_at=_T0,
        acquired_at_original_tz="Europe/Moscow",
        acquired_by="analyst.one",
        source_description="host-42",
    )
    confirmed_entity = Entity(
        id=100,
        case_id=_CASE_ID,
        entity_type="Domain",
        value="ransomware.example",
        normalized_value="ransomware.example",
        first_seen=_T0,
        first_seen_original_tz="UTC",
        last_seen=_T0,
        last_seen_original_tz="Asia/Riyadh",
        source_module="analysis.ioc",
        attributes={},
        confidence=None,  # confirmed tier
    )
    probabilistic_entity = Entity(
        id=101,
        case_id=_CASE_ID,
        entity_type="IP",
        value="203.0.113.9",
        normalized_value="203.0.113.9",
        first_seen=_T0,
        first_seen_original_tz="UTC",
        last_seen=_T0,
        last_seen_original_tz="UTC",
        source_module="analysis.ioc",
        attributes={},
        confidence=0.6,  # probabilistic tier
    )
    confirmed_finding = Finding(
        id=10,
        case_id=_CASE_ID,
        evidence_id=1,
        module_id="analysis.ioc",
        severity="high",
        title="Ransomware C2 domain contacted",
        description="Host resolved ransomware.example.",
        observed_at=_T0,
        observed_at_original_tz="Europe/Moscow",
    )
    probabilistic_finding = ProbabilisticFinding(
        id=20,
        case_id=_CASE_ID,
        evidence_id=1,
        module_id="analysis.classifier",
        severity="medium",
        title="Likely ransomware family",
        description="Classifier matched family strings.",
        observed_at=_T0,
        observed_at_original_tz="UTC",
        confidence=0.82,
        method_description="string + import hashing",
        limitations="training set is partial",
    )
    return {
        Case: [case],
        Evidence: [evidence],
        Entity: [confirmed_entity, probabilistic_entity],
        Finding: [confirmed_finding],
        ProbabilisticFinding: [probabilistic_finding],
    }


def _client():
    rows = _rows()
    client, _, _ = make_client(case=rows[Case][0], rows=rows)  # type: ignore[index]
    return client


def test_search_groups_results_by_resource() -> None:
    body = _client().get("/search", params={"q": "ransomware"}).json()

    assert body["query"] == "ransomware"
    assert body["case_id"] is None
    assert {c["case_number"] for c in body["cases"]} == {"CASE-7"}
    assert {e["sha256"] for e in body["evidence"]} == {"a" * 64}
    assert body["counts"]["findings_confirmed"] == 1
    assert body["counts"]["findings_probabilistic"] == 1


def test_r4_confirmed_and_probabilistic_findings_are_separate_lists() -> None:
    body = _client().get("/search", params={"q": "ransomware"}).json()

    confirmed_titles = {f["title"] for f in body["findings_confirmed"]}
    probabilistic_titles = {f["title"] for f in body["findings_probabilistic"]}
    assert confirmed_titles == {"Ransomware C2 domain contacted"}
    assert probabilistic_titles == {"Likely ransomware family"}
    # No bleed: a probabilistic finding never appears in the confirmed list.
    assert "Likely ransomware family" not in confirmed_titles

    # Confirmed hits carry the confirmed tier and NO probabilistic-only fields.
    (confirmed,) = body["findings_confirmed"]
    assert confirmed["tier"] == "confirmed"
    assert confirmed["confidence"] is None
    assert confirmed["method_description"] is None
    assert confirmed["limitations"] is None

    # Probabilistic hits carry the tier + confidence + the reasoning fields.
    (probabilistic,) = body["findings_probabilistic"]
    assert probabilistic["tier"] == "probabilistic"
    assert probabilistic["confidence"] == 0.82
    assert probabilistic["method_description"]
    assert probabilistic["limitations"]


def test_r4_entity_tier_derived_from_confidence() -> None:
    body = _client().get("/search", params={"q": "ransomware"}).json()

    tiers = {e["entity_id"]: e["tier"] for e in body["entities"]}
    assert tiers[100] == "confirmed"  # confidence is None
    assert tiers[101] == "probabilistic"  # confidence present


def test_r8_timestamps_carry_original_tz_companion() -> None:
    body = _client().get("/search", params={"q": "ransomware"}).json()

    (confirmed,) = body["findings_confirmed"]
    assert confirmed["observed_at"] is not None
    assert confirmed["observed_at_original_tz"] == "Europe/Moscow"

    entity = next(e for e in body["entities"] if e["entity_id"] == 100)
    assert entity["first_seen_original_tz"] == "UTC"
    assert entity["last_seen_original_tz"] == "Asia/Riyadh"

    (evidence,) = body["evidence"]
    assert evidence["acquired_at_original_tz"] == "Europe/Moscow"


def test_search_response_never_carries_ai_suggestions() -> None:
    # AI output is quarantined to its own R6 resource — it must not appear in case search at all.
    body = _client().get("/search", params={"q": "ransomware"}).json()
    assert "ai_suggestions" not in body


def test_blank_or_too_short_query_is_422_not_500() -> None:
    client = _client()
    assert client.get("/search", params={"q": "a"}).status_code == 422
    assert client.get("/search", params={"q": ""}).status_code == 422


def test_limit_out_of_range_is_422() -> None:
    client = _client()
    assert client.get("/search", params={"q": "ransomware", "limit": 0}).status_code == 422
    assert client.get("/search", params={"q": "ransomware", "limit": 999}).status_code == 422
