"""Configuration for the graph-build projection (correlation.graph).

Connection details for the Neo4j MIRROR come only from the environment (R7): ``NEO4J_URI``,
``NEO4J_USER``, ``NEO4J_PASSWORD`` (names in ``.env.example``, values never in source). Neo4j is
a traversable projection of the Postgres source of truth; this config carries no custody or
storage authority.

The ``SAME_AS`` constants are fixed by the contract of a weak-identity name match: the exact
``method_description``/``limitations`` a human reviewer sees, and the conservative confidence a
name-collision lead earns. They live here so the projection reads one documented value, not a
scattered literal.
"""

from __future__ import annotations

import os
from dataclasses import dataclass

# The single node label every projected entity carries. A single label keeps the uniqueness
# constraint (on the `key` property) simple and edition-portable (Community-safe).
DEFAULT_NODE_LABEL = "GraphNode"
DEFAULT_NEO4J_DATABASE = "neo4j"

# A weak-identity name match is a lead, not identity — a deliberately low, fixed confidence.
SAME_AS_CONFIDENCE = 0.3
# The exact reviewer-facing provenance a SAME_AS carries (per the module contract).
SAME_AS_METHOD_DESCRIPTION = "name match across sources"
SAME_AS_LIMITATIONS = "name collision is not identity; requires human confirmation"

# The two tier values, mirroring the R4 confirmed/probabilistic split onto every node and edge.
TIER_CONFIRMED = "confirmed"
TIER_PROBABILISTIC = "probabilistic"


@dataclass(frozen=True)
class Neo4jConfig:
    """Neo4j connection + projection settings.

    * ``uri`` / ``user`` / ``password`` — the driver connection (env only, R7).
    * ``database`` — the Neo4j database name (``neo4j`` by default).
    * ``node_label`` — the label all projected nodes carry.
    * ``same_as_confidence`` — the confidence assigned to a weak-identity SAME_AS lead.
    """

    uri: str
    user: str
    password: str
    database: str = DEFAULT_NEO4J_DATABASE
    node_label: str = DEFAULT_NODE_LABEL
    same_as_confidence: float = SAME_AS_CONFIDENCE

    def __post_init__(self) -> None:
        if not 0.0 <= self.same_as_confidence <= 1.0:
            raise ValueError(
                f"same_as_confidence must be within [0, 1]; got {self.same_as_confidence}"
            )

    @classmethod
    def from_env(cls) -> Neo4jConfig:
        """Build config from the environment (R7). Raises if a required var is unset."""
        uri = os.environ.get("NEO4J_URI")
        user = os.environ.get("NEO4J_USER")
        password = os.environ.get("NEO4J_PASSWORD")
        missing = [
            name
            for name, value in (
                ("NEO4J_URI", uri),
                ("NEO4J_USER", user),
                ("NEO4J_PASSWORD", password),
            )
            if not value
        ]
        if missing:
            raise ValueError(
                f"missing required Neo4j environment variable(s): {', '.join(missing)}"
            )
        assert uri is not None and user is not None and password is not None  # for type-narrowing
        return cls(
            uri=uri,
            user=user,
            password=password,
            database=os.environ.get("NEO4J_DATABASE") or DEFAULT_NEO4J_DATABASE,
            same_as_confidence=float(
                os.environ.get("GRAPH_SAME_AS_CONFIDENCE", str(SAME_AS_CONFIDENCE))
            ),
        )
