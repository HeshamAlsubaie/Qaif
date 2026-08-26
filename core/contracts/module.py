"""The ForensicModule protocol, its result container, and output validation.

This is the single most important interface in the project (CLAUDE.md §4).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Protocol, runtime_checkable

from pydantic import BaseModel, ConfigDict, Field

from .common import VALID_OUTPUT_TYPES, OutputType
from .entity import Entity
from .finding import Finding
from .relationship import Relationship


class Artifact(BaseModel):
    """A derived file produced by a module: hashed and traceable to evidence.

    ``attributes`` carries provenance a derived file needs to be reproducible —
    for a tool-produced log, the exact image digest and tool version that
    generated it (Prompt 6.3: a report must list tools and versions; an artifact
    whose producing version is unknown cannot be reproduced years later). It
    mirrors :attr:`core.contracts.Entity.attributes`.
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    path: Path
    sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    evidence_id: str = Field(min_length=1)
    attributes: dict[str, Any] = Field(default_factory=dict)


class ModuleError(BaseModel):
    """A non-fatal error a module wants to surface (never silently swallowed)."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    message: str = Field(min_length=1)
    module_id: str | None = None
    evidence_id: str | None = None
    detail: str | None = None


@runtime_checkable
class Evidence(Protocol):
    """The minimal, read-only view of evidence a module is allowed to see.

    Deliberately narrow and structural: a module is handed the path to a
    *verified copy* (R1) — explicitly, via :attr:`copy_path`, never by scanning a
    directory — plus the metadata it needs to decide support and record
    provenance. It carries **no** chain of custody, no storage handles, and no
    database access. The full evidence record lives in Layer 2
    (``core.evidence``); ``core.evidence.EvidenceView`` is the concrete type that
    structurally satisfies this protocol.

    A module must open ``copy_path`` and nothing else; it must never touch the
    original evidence object (R1).

    Members are declared read-only (properties), so an immutable implementation
    such as ``core.evidence.EvidenceView`` (a frozen dataclass) satisfies it.
    """

    @property
    def evidence_id(self) -> str: ...
    @property
    def sha256(self) -> str: ...
    @property
    def copy_path(self) -> Path: ...
    @property
    def original_filename(self) -> str: ...
    @property
    def evidence_type(self) -> str: ...
    @property
    def size_bytes(self) -> int: ...


@runtime_checkable
class ForensicModule(Protocol):
    """Every ingestion and analysis module implements exactly this (§4)."""

    module_id: str
    module_version: str
    output_type: OutputType

    def supports(self, evidence: Evidence) -> bool: ...

    def analyze(self, evidence: Evidence, workdir: Path) -> ModuleResult: ...


@dataclass(frozen=True)
class ModuleResult:
    """What a module returns. Modules never write to the database directly;
    they return results and the core persists them (§4).

    ``output_type`` is the result's tier and the **single source of truth** for
    whether its output is probabilistic — a module builds its result with its own
    declared ``output_type`` (``ModuleResult(output_type=self.output_type, ...)``).
    :attr:`is_probabilistic` is *derived* from it, never stored independently, so the
    two can never drift. A result whose ``output_type`` contradicts the module that
    produced it is rejected by :func:`validate_result` (R4).
    """

    output_type: OutputType
    entities: list[Entity] = field(default_factory=list)
    relationships: list[Relationship] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    artifacts: list[Artifact] = field(default_factory=list)
    errors: list[ModuleError] = field(default_factory=list)

    def __post_init__(self) -> None:
        """Reject an unknown ``output_type`` at construction (never a bad tier)."""
        if self.output_type not in VALID_OUTPUT_TYPES:
            raise ValueError(
                f"output_type must be one of {sorted(VALID_OUTPUT_TYPES)}; got {self.output_type!r}"
            )

    @property
    def is_probabilistic(self) -> bool:
        """Whether this result is probabilistic — derived solely from ``output_type``.

        There is deliberately no separate stored flag: this cannot disagree with
        ``output_type`` because it *is* ``output_type``.
        """
        return self.output_type == "probabilistic"


def _check_confidence_presence(output_type: str, confidence: float | None, context: str) -> None:
    if output_type == "probabilistic" and confidence is None:
        raise ValueError(f"{context}: a probabilistic module must set a confidence (§4)")
    if output_type == "confirmed" and confidence is not None:
        raise ValueError(f"{context}: a confirmed module must not set a confidence (R4)")


def validate_result(output_type: str, result: ModuleResult) -> None:
    """Enforce §4/R4: a module's declared tier and its result must agree, and a
    probabilistic module must set a confidence on every entity and relationship it
    emits while a confirmed module sets none.

    *output_type* is the declaring module's ``output_type``. It is cross-checked
    against ``result.output_type`` first: a result whose tier contradicts the module
    that produced it is rejected before any other check (there is one source of
    truth, and this is where a disagreement is caught). This is the boundary check
    the core runs before persisting a module's output. Raises ``ValueError`` on the
    first violation.
    """
    if output_type not in VALID_OUTPUT_TYPES:
        raise ValueError(
            f"output_type must be one of {sorted(VALID_OUTPUT_TYPES)}; got {output_type!r}"
        )
    if result.output_type != output_type:
        raise ValueError(
            f"output_type mismatch: the module declares {output_type!r} but its ModuleResult "
            f"carries {result.output_type!r}; a result cannot disagree with its module (R4)"
        )
    for entity in result.entities:
        _check_confidence_presence(
            output_type, entity.confidence, f"entity {entity.entity_type.value}:{entity.value}"
        )
    for relationship in result.relationships:
        _check_confidence_presence(output_type, relationship.confidence, "relationship")
