"""The graph-build module (Layer 4): ``correlation.graph``.

Projects the Postgres source of truth (entities + relationships produced by every ingestion /
analysis module) into a Neo4j MIRROR so a case can be TRAVERSED as a connected graph. Neo4j holds
NO custody authority: custody (R3), audit (R10), WORM refs and evidence stay in Postgres, and the
mirror is fully rebuildable from it — :meth:`rebuild_case` / :meth:`rebuild_all` prove exactly
that by clearing Neo4j and re-projecting.

Entity resolution is the core job (see :mod:`.planner`): strong-identity types MERGE to one node
per identity (auditable, provenance-preserving), weak-identity types stay separate and earn a
probabilistic ``SAME_AS`` a human confirms. Every node and edge carries a ``tier`` so the R4
confirmed/probabilistic boundary is queryable in the graph itself.

This is a Layer-4 correlation component, not a ForensicModule: it does not take Evidence or
produce a ModuleResult. It reads Layer 2/3 output and writes the mirror — it never calls an
ingestion/analysis module or the Layer-5 agent (§4 downward-only).
"""

from __future__ import annotations

from .backend import GraphBackend
from .classification import DEFAULT_CLASSIFICATION, Classification
from .config import Neo4jConfig
from .models import GraphPlan, OrphanFinding, ProjectionReport
from .planner import build_plan
from .source import GraphSource

_MODULE_ID = "correlation.graph"
_MODULE_VERSION = "1.0.0"


def orphan_findings(plan: GraphPlan) -> tuple[OrphanFinding, ...]:
    """Explicit custody-trace-break findings — one per node with no derivable evidence id.

    A node whose evidence derivation is empty has no traceable path back to custodied evidence.
    This surfaces the break in human-readable form (omission-visibility for custody); the node is
    still projected but flagged ``evidence_orphan``, so it is never silently treated as grounded.
    """
    return tuple(
        OrphanFinding(
            node_key=node.key,
            entity_type=node.entity_type,
            value=node.value,
            message=(
                f"node {node.key} ({node.entity_type} {node.value!r}) has no derivable evidence "
                f"back-reference — custody trace broken"
            ),
        )
        for node in plan.nodes
        if node.evidence_orphan
    )


class CorrelationGraphModule:
    """Projects (and rebuilds) the Neo4j case graph from the Postgres source of truth."""

    module_id: str = _MODULE_ID
    module_version: str = _MODULE_VERSION

    def __init__(
        self,
        source: GraphSource,
        backend: GraphBackend,
        config: Neo4jConfig,
        classification: Classification = DEFAULT_CLASSIFICATION,
    ) -> None:
        self._source = source
        self._backend = backend
        self._config = config
        self._classification = classification

    def project_case(self, case_id: int) -> ProjectionReport:
        """Read *case_id* from Postgres and MERGE its projection into Neo4j (idempotent).

        Ensures the schema (uniqueness constraint + indexes) first, then applies the plan with
        MERGE semantics, so running it twice reconciles rather than duplicates. Returns a
        :class:`ProjectionReport`: the applied plan plus any ORPHAN findings (nodes with no
        derivable evidence back-reference — a custody-trace break the caller must surface).
        """
        self._backend.ensure_schema()
        data = self._source.read(case_id)
        plan = build_plan(data, self._classification, self._config)
        self._backend.apply_plan(plan)
        return ProjectionReport(plan=plan, orphans=orphan_findings(plan))

    def rebuild_case(self, case_id: int) -> ProjectionReport:
        """Clear *case_id* from the mirror and re-project it from Postgres (mirror is derived).

        Proves the graph is reconstructible from the source of truth for a single case: nothing
        in Neo4j is authoritative, so wiping and rebuilding yields an identical graph.
        """
        self._backend.ensure_schema()
        self._backend.clear_case(case_id)
        return self.project_case(case_id)

    def rebuild_all(self) -> dict[int, ProjectionReport]:
        """Clear the ENTIRE mirror and re-project every case from Postgres.

        The strongest statement that Neo4j is a rebuildable view: after this, the graph is exactly
        what Postgres implies, and any prior Neo4j state is gone. Custody/audit in Postgres are
        never touched.
        """
        self._backend.ensure_schema()
        self._backend.clear_all()
        reports: dict[int, ProjectionReport] = {}
        for case_id in self._source.case_ids():
            data = self._source.read(case_id)
            plan = build_plan(data, self._classification, self._config)
            self._backend.apply_plan(plan)
            reports[case_id] = ProjectionReport(plan=plan, orphans=orphan_findings(plan))
        return reports
