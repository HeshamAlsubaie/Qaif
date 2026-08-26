"""Tests for core.contracts.module — ModuleResult, Artifact, ModuleError, validate_result."""

from dataclasses import FrozenInstanceError, dataclass
from datetime import UTC, datetime
from pathlib import Path

import pytest
from pydantic import ValidationError

from core.contracts import (
    Artifact,
    Entity,
    EntityType,
    Evidence,
    ModuleError,
    ModuleResult,
    Relationship,
    RelationshipType,
    validate_result,
)
from core.evidence.view import EvidenceView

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
    result = ModuleResult(output_type="confirmed")
    assert result.entities == []
    assert result.relationships == []
    assert result.findings == []
    assert result.artifacts == []
    assert result.errors == []


def test_module_result_is_frozen():
    result = ModuleResult(output_type="confirmed")
    with pytest.raises(FrozenInstanceError):
        result.entities = [entity()]


def test_module_result_rejects_unknown_output_type_at_construction():
    with pytest.raises(ValueError, match="output_type"):
        ModuleResult(output_type="guess")


def test_is_probabilistic_is_derived_from_output_type():
    # One source of truth: is_probabilistic is derived, never a second stored flag,
    # so it can never disagree with output_type.
    assert ModuleResult(output_type="probabilistic").is_probabilistic is True
    assert ModuleResult(output_type="confirmed").is_probabilistic is False


def test_validate_result_rejects_module_result_tier_mismatch():
    # A probabilistic module cannot emit a confirmed-tier result, or vice versa —
    # the contradiction is rejected before any confidence check.
    with pytest.raises(ValueError, match="mismatch"):
        validate_result("probabilistic", ModuleResult(output_type="confirmed"))
    with pytest.raises(ValueError, match="mismatch"):
        validate_result("confirmed", ModuleResult(output_type="probabilistic"))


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


def test_artifact_attributes_default_empty_and_accept_provenance():
    bare = Artifact(path=Path("x"), sha256="a" * 64, evidence_id="ev-1")
    assert bare.attributes == {}
    with_prov = Artifact(
        path=Path("conn.log"),
        sha256="a" * 64,
        evidence_id="ev-1",
        attributes={"image": "zeek/zeek:7.0.10@sha256:dead", "tool_version": "zeek 7.0.10"},
    )
    assert with_prov.attributes["tool_version"] == "zeek 7.0.10"


def test_module_error_requires_message():
    with pytest.raises(ValidationError):
        ModuleError(message="")


def test_module_error_valid():
    err = ModuleError(message="parser failed", module_id="network.zeek")
    assert err.module_id == "network.zeek"


def test_probabilistic_entity_without_confidence_rejected():
    result = ModuleResult(output_type="probabilistic", entities=[entity(confidence=None)])
    with pytest.raises(ValueError, match="confidence"):
        validate_result("probabilistic", result)


def test_confirmed_entity_with_confidence_rejected():
    result = ModuleResult(output_type="confirmed", entities=[entity(confidence=0.5)])
    with pytest.raises(ValueError, match="confidence"):
        validate_result("confirmed", result)


def test_probabilistic_entity_with_confidence_ok():
    validate_result(
        "probabilistic",
        ModuleResult(output_type="probabilistic", entities=[entity(confidence=0.9)]),
    )


def test_confirmed_entity_without_confidence_ok():
    validate_result(
        "confirmed", ModuleResult(output_type="confirmed", entities=[entity(confidence=None)])
    )


def test_probabilistic_relationship_without_confidence_rejected():
    result = ModuleResult(
        output_type="probabilistic", relationships=[relationship(confidence=None)]
    )
    with pytest.raises(ValueError, match="confidence"):
        validate_result("probabilistic", result)


def test_confirmed_relationship_with_confidence_rejected():
    result = ModuleResult(output_type="confirmed", relationships=[relationship(confidence=0.5)])
    with pytest.raises(ValueError, match="confidence"):
        validate_result("confirmed", result)


def test_validate_result_rejects_unknown_output_type():
    with pytest.raises(ValueError, match="output_type"):
        validate_result("nonsense", ModuleResult(output_type="confirmed"))


# --- Evidence view: the read-only structural protocol modules receive ---------


def test_evidence_view_structurally_satisfies_protocol():
    # The concrete core.evidence view must satisfy the contract's Evidence protocol
    # — including copy_path and the metadata a module needs to route and provenance.
    view = EvidenceView(
        evidence_id="1",
        sha256="a" * 64,
        copy_path=Path("/wd/copy.txt"),
        original_filename="copy.txt",
        evidence_type="text",
        size_bytes=42,
    )
    assert isinstance(view, Evidence)  # runtime_checkable structural check


def test_evidence_view_missing_copy_path_is_rejected():
    # A view without copy_path does not satisfy the protocol: modules must be
    # handed the verified copy explicitly, never left to discover it.
    @dataclass(frozen=True)
    class NoCopyPath:
        evidence_id: str = "1"
        sha256: str = "a" * 64
        original_filename: str = "f.txt"
        evidence_type: str = "text"
        size_bytes: int = 0

    assert not isinstance(NoCopyPath(), Evidence)
