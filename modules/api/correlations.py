"""The correlations (4.3) read source for the API — probabilistic-only, and strictly read-only.

The API does not re-derive Layer-4: it reads the attribution output. The default
:class:`NullCorrelationSource` returns nothing (the ``core`` profile has no Neo4j graph projection
to correlate over — §10). When the graph projection IS available (the ``full`` profile),
:class:`AttributionCorrelationSource` computes correlations the SAME way the attribution module
does — EXCEPT it never writes: it calls the pure :func:`attribute` engine and skips the
``apply_plan`` MERGE, so hitting ``/correlations`` mutates no store. Every correlation it yields is
probabilistic and awaiting human review (R4/R6) — the API surfaces leads, it never confirms them.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol, runtime_checkable

from modules.correlation.attribution import (
    AttributionConfig,
    GraphView,
    attribute,
    graph_view_from_backend,
    timeline_view_from_result,
)
from modules.correlation.graph import GraphBackend
from modules.correlation.timeline import (
    CorrelationTimelineModule,
    TimelineConfig,
    TimelineSource,
)


@dataclass(frozen=True)
class CorrelationView:
    """A probabilistic correlation flattened for the API, with its two entities' evidence grounding.

    ``cited_evidence_ids`` is the union of the evidence backing the two correlated entities — the
    provenance a reviewer needs to judge the lead. The correlation itself asserts no new evidence.
    """

    source_key: str
    target_key: str
    source_entity: str
    target_entity: str
    signal_kinds: tuple[str, ...]
    independent_signal_count: int
    single_signal: bool
    confidence: float
    cited_evidence_ids: tuple[int, ...]


@runtime_checkable
class CorrelationSource(Protocol):
    """A read-only source of a case's 4.3 correlations."""

    description: str

    def read(self, case_id: int) -> tuple[CorrelationView, ...]: ...


class NullCorrelationSource:
    """No correlations available (no graph projection wired — the ``core`` profile). Read-only."""

    description: str = (
        "No graph projection is wired to this API instance; correlations require the Layer-4 "
        "attribution graph (the 'full' compose profile with Neo4j). None are available."
    )

    def read(self, case_id: int) -> tuple[CorrelationView, ...]:
        return ()


class AttributionCorrelationSource:
    """Computes 4.3 correlations read-only from the graph projection + timeline (no writes).

    It mirrors ``CorrelationAttributionModule`` but deliberately omits the ``apply_plan`` MERGE:
    the API must never mutate the graph, so it only READS the graph/timeline and runs the pure
    inference engine. The result is identical in content to what a persisted run would surface.
    """

    description: str = (
        "Probable links inferred from converging structural/temporal signals over the case graph "
        "and timeline. Probabilistic and machine-inferred — each awaits human review (R4/R6)."
    )

    def __init__(
        self,
        graph_backend: GraphBackend,
        timeline_source: TimelineSource,
        config: AttributionConfig | None = None,
        timeline_config: TimelineConfig | None = None,
    ) -> None:
        self._backend = graph_backend
        self._timeline_source = timeline_source
        self._config = config or AttributionConfig()
        self._timeline_config = timeline_config or TimelineConfig()

    def read(self, case_id: int) -> tuple[CorrelationView, ...]:
        graph_view = graph_view_from_backend(self._backend, case_id)
        timeline_result = CorrelationTimelineModule(
            self._timeline_source, self._timeline_config
        ).reconcile_case(case_id)
        timeline_view = timeline_view_from_result(case_id, timeline_result)
        result = attribute(graph_view, timeline_view, self._config)  # pure — NO apply_plan (R5)
        evidence_by_key = _evidence_by_node_key(graph_view)
        return tuple(
            CorrelationView(
                source_key=c.source_key,
                target_key=c.target_key,
                source_entity=c.source_entity,
                target_entity=c.target_entity,
                signal_kinds=tuple(sorted({s.kind for s in c.signals})),
                independent_signal_count=c.independent_signal_count,
                single_signal=c.single_signal,
                confidence=c.confidence,
                cited_evidence_ids=tuple(
                    sorted(
                        evidence_by_key.get(c.source_key, frozenset())
                        | evidence_by_key.get(c.target_key, frozenset())
                    )
                ),
            )
            for c in result.correlations
        )


def _evidence_by_node_key(graph: GraphView) -> dict[str, frozenset[int]]:
    """Map each graph node key to the set of evidence ids grounding it."""
    return {n.key: frozenset(n.evidence_ids) for n in graph.nodes}
