"""Graph-build module (Layer 4): ``correlation.graph``.

Projects the Postgres source of truth (entities + relationships) into a Neo4j MIRROR for
traversal. Neo4j holds no custody authority (custody/audit/WORM stay in Postgres, R3/R10) and is
rebuildable from it. Strong-identity entities MERGE to one node per identity (auditable
provenance); weak-identity entities stay separate and earn a probabilistic ``SAME_AS``. Every
node and edge carries a ``tier`` so the R4 confirmed/probabilistic boundary is queryable.
"""

from __future__ import annotations

from .backend import (
    ALLOWED_REL_TYPES,
    GraphBackend,
    UnknownRelationshipTypeError,
    edge_to_props,
    group_edges_by_type,
    node_to_props,
    validate_rel_type,
)
from .classification import (
    DEFAULT_CLASSIFICATION,
    STRONG,
    STRONG_IDENTITY_TYPES,
    WEAK,
    WEAK_IDENTITY_TYPES,
    Classification,
)
from .config import (
    SAME_AS_CONFIDENCE,
    SAME_AS_LIMITATIONS,
    SAME_AS_METHOD_DESCRIPTION,
    TIER_CONFIRMED,
    TIER_PROBABILISTIC,
    Neo4jConfig,
)
from .errors import CorrelationGraphError
from .memory import InMemoryGraphBackend, StaticGraphSource
from .models import (
    CaseGraphData,
    EdgeSpec,
    EntityRow,
    GraphPlan,
    NodeProvenance,
    NodeSpec,
    OrphanFinding,
    ProjectionReport,
    RelationshipRow,
)
from .module import CorrelationGraphModule, orphan_findings
from .planner import build_plan
from .source import GraphSource, PostgresGraphSource

__all__ = [
    "ALLOWED_REL_TYPES",
    "DEFAULT_CLASSIFICATION",
    "SAME_AS_CONFIDENCE",
    "SAME_AS_LIMITATIONS",
    "SAME_AS_METHOD_DESCRIPTION",
    "STRONG",
    "STRONG_IDENTITY_TYPES",
    "TIER_CONFIRMED",
    "TIER_PROBABILISTIC",
    "WEAK",
    "WEAK_IDENTITY_TYPES",
    "CaseGraphData",
    "Classification",
    "CorrelationGraphError",
    "CorrelationGraphModule",
    "EdgeSpec",
    "EntityRow",
    "GraphBackend",
    "GraphPlan",
    "GraphSource",
    "InMemoryGraphBackend",
    "Neo4jConfig",
    "NodeProvenance",
    "NodeSpec",
    "OrphanFinding",
    "PostgresGraphSource",
    "ProjectionReport",
    "RelationshipRow",
    "StaticGraphSource",
    "UnknownRelationshipTypeError",
    "build_plan",
    "edge_to_props",
    "group_edges_by_type",
    "node_to_props",
    "orphan_findings",
    "validate_rel_type",
]
