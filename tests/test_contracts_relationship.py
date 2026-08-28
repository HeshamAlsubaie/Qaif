"""Tests for core.contracts.relationship — Relationship model."""

from datetime import UTC, datetime, timedelta, timezone

import pytest
from pydantic import ValidationError

from core.contracts import Entity, EntityType, Relationship, RelationshipType

AWARE = datetime(2024, 1, 1, tzinfo=UTC)
NAIVE = datetime(2024, 1, 1)  # noqa: DTZ001 (intentionally naive)

RELATIONSHIP_TYPES = {
    "RESOLVED_TO",
    "CONNECTED_TO",
    "SENT_FROM",
    "CONTROLS",
    "FUNDED",
    "EXECUTED_ON",
    "AUTHENTICATED_AS",
    "ATTRIBUTED_TO",
    "CLAIMED",
    "CLUSTERED_WITH",
    "DEPLOYED",
    "PROXIES",
    "CLASSIFIED_AS",
    "ASSOCIATED_WITH",
    "SAME_AS",
    "CORRELATED_WITH",
}


def entity(value="1.1.1.1"):
    return Entity(
        entity_type=EntityType.IP,
        value=value,
        first_seen=AWARE,
        last_seen=AWARE,
        source_module="test.module",
    )


def make_rel(**overrides):
    base = {
        "source": entity("1.1.1.1"),
        "target": entity("2.2.2.2"),
        "relationship_type": RelationshipType.CONNECTED_TO,
        "timestamp": AWARE,
        "source_module": "test.module",
        "evidence_id": "ev-1",
    }
    base.update(overrides)
    return Relationship(**base)


def test_relationship_type_enum_exact():
    assert {member.value for member in RelationshipType} == RELATIONSHIP_TYPES


def test_valid_relationship():
    assert make_rel().evidence_id == "ev-1"


def test_missing_evidence_id_rejected():
    with pytest.raises(ValidationError):
        Relationship(
            source=entity(),
            target=entity(),
            relationship_type=RelationshipType.CONNECTED_TO,
            timestamp=AWARE,
            source_module="test.module",
        )


def test_empty_evidence_id_rejected():
    with pytest.raises(ValidationError):
        make_rel(evidence_id="")


def test_naive_timestamp_rejected():
    with pytest.raises(ValidationError):
        make_rel(timestamp=NAIVE)


def test_non_utc_timestamp_converted_and_offset_recorded():
    plus_three = datetime(2024, 1, 1, 3, 0, 0, tzinfo=timezone(timedelta(hours=3)))
    rel = make_rel(timestamp=plus_three)
    assert rel.timestamp == datetime(2024, 1, 1, 0, 0, 0, tzinfo=UTC)
    assert rel.timestamp_original_tz == "+03:00"


def test_utc_timestamp_records_utc_provenance():
    assert make_rel().timestamp_original_tz == "UTC"


def test_confidence_out_of_range_rejected():
    with pytest.raises(ValidationError):
        make_rel(confidence=2.0)


def test_relationship_is_frozen():
    rel = make_rel()
    with pytest.raises(ValidationError):
        rel.evidence_id = "ev-2"
