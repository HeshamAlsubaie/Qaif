"""The QAIF plugin contract: the single interface every module is built against.

If this package changes after Phase 2, modules built on it must be revisited —
treat it as stable.
"""

from __future__ import annotations

from .common import VALID_OUTPUT_TYPES, OutputType, tier_for_confidence
from .entity import Entity, EntityType, normalize_value
from .finding import Finding
from .module import (
    Artifact,
    Evidence,
    ForensicModule,
    ModuleError,
    ModuleResult,
    validate_result,
)
from .registry import (
    DuplicateModuleError,
    InvalidOutputTypeError,
    ModuleRegistry,
)
from .relationship import Relationship, RelationshipType

__all__ = [
    "VALID_OUTPUT_TYPES",
    "Artifact",
    "DuplicateModuleError",
    "Entity",
    "EntityType",
    "Evidence",
    "Finding",
    "ForensicModule",
    "InvalidOutputTypeError",
    "ModuleError",
    "ModuleRegistry",
    "ModuleResult",
    "OutputType",
    "Relationship",
    "RelationshipType",
    "normalize_value",
    "tier_for_confidence",
    "validate_result",
]
