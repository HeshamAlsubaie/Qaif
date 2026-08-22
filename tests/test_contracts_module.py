"""Tests for core.contracts.module — ModuleResult, Artifact, ModuleError, validate_result."""

from dataclasses import FrozenInstanceError
from datetime import UTC, datetime
from pathlib import Path

import pytest
from pydantic import ValidationError

from core.contracts import (
    Artifact,
    Entity,
    EntityType,
    ModuleError,
    ModuleResult,
    Relationship,
    RelationshipType,
    validate_result,
)

AWARE = datetime(2024, 1, 1, tzinfo=UTC)


def entity(confidence=None):
    return Entity(
        entity_type=EntityType.IP,
        value="1.2.3.4",
        first_seen=AWARE,
        last_seen=AWARE,
        source_module="test.module",
        confidence=confidence,
    )


def relationship(confidence=None):
    return Relationship(
        source=entity(confidence),
        target=entity(confidence),
        relationship_type=RelationshipType.CONNECTED_TO,
        timestamp=AWARE,
        source_module="test.module",
        evidence_id="ev-1",
        confidence=confidence,
    )


def test_module_result_defaults_are_empty():
    result = ModuleResult()
    assert result.entities == []
    assert result.relationships == []
    assert result.findings == []
    assert result.artifacts == []
    assert result.errors == []


def test_module_result_is_frozen():
    result = ModuleResult()
    with pytest.raises(FrozenInstanceError):
        result.entities = [entity()]


def test_artifact_valid():
    artifact = Artifact(path=Path("out/derived.bin"), sha256="a" * 64, evidence_id="ev-1")
    assert artifact.evidence_id == "ev-1"


def test_artifact_rejects_bad_sha256():
    with pytest.raises(ValidationError):
        Artifact(path=Path("x"), sha256="NOTHEX", evidence_id="ev-1")


def test_artifact_rejects_uppercase_sha256():
    with pytest.raises(ValidationError):
        Artifact(path=Path("x"), sha256="A" * 64, evidence_id="ev-1")


def test_artifact_requires_evidence_id():
    with pytest.raises(ValidationError):
        Artifact(path=Path("x"), sha256="a" * 64, evidence_id="")


def test_module_error_requires_message():
    with pytest.raises(ValidationError):
        ModuleError(message="")


def test_module_error_valid():
    err = ModuleError(message="parser failed", module_id="network.zeek")
    assert err.module_id == "network.zeek"


def test_probabilistic_entity_without_confidence_rejected():
    result = ModuleResult(entities=[entity(confidence=None)])
    with pytest.raises(ValueError, match="confidence"):
        validate_result("probabilistic", result)


def test_confirmed_entity_with_confidence_rejected():
    result = ModuleResult(entities=[entity(confidence=0.5)])
    with pytest.raises(ValueError, match="confidence"):
        validate_result("confirmed", result)


def test_probabilistic_entity_with_confidence_ok():
    validate_result("probabilistic", ModuleResult(entities=[entity(confidence=0.9)]))


def test_confirmed_entity_without_confidence_ok():
    validate_result("confirmed", ModuleResult(entities=[entity(confidence=None)]))


def test_probabilistic_relationship_without_confidence_rejected():
    result = ModuleResult(relationships=[relationship(confidence=None)])
    with pytest.raises(ValueError, match="confidence"):
        validate_result("probabilistic", result)


def test_confirmed_relationship_with_confidence_rejected():
    result = ModuleResult(relationships=[relationship(confidence=0.5)])
    with pytest.raises(ValueError, match="confidence"):
        validate_result("confirmed", result)


def test_validate_result_rejects_unknown_output_type():
    with pytest.raises(ValueError, match="output_type"):
        validate_result("nonsense", ModuleResult())
