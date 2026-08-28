"""Seed ONE realistic demo case into Postgres + project its graph into Neo4j (dev/lab only).

Purpose
-------
Give the frontend and the training lab a single, *referable* case to load — one whose every view
(header, evidence+custody, tiered findings, graph, timeline, AI-suggestion review queue) renders
real data produced by the platform's real code paths, not hand-forged JSON. This is GLUE: it
persists a fixed demo case and calls the same custody / graph / timeline modules the running
platform uses, so what the UI shows is genuinely what those modules produce.

It is a developer/operator tool, NOT part of the application surface. It is never imported by the
API and exposes no HTTP route; the only way to run it is a human invoking ``python -m
scripts.seed_case``. All connection settings come from the environment (R7) — no secret in code.

What it seeds (mirrors the proven ``modules/api/tests/test_api_integration.py::_seed`` logic, then
extends it so every view has content):

* a :class:`~core.cases.models.Case` at a FIXED ``id``/``case_number`` (stable + referable);
* one pcap :class:`~core.db.models.Evidence` with a SHA-256 (R2) and an append-only custody chain
  ``ACQUIRED -> ANALYZED`` written through :func:`~core.evidence.custody.append_custody_entry` (R3);
* two entities across BOTH tiers (R4): a CONFIRMED ``Domain`` (``confidence=None``) and a
  PROBABILISTIC ``IP`` (``confidence=0.6``); the IP's ingest tz is recorded as *unrecorded*
  (a blank/"unknown" marker) so the real timeline module surfaces a genuine ``assumed_tz``;
* a ``RESOLVED_TO`` relationship (contract-valid type) citing the evidence;
* a CONFIRMED :class:`~core.db.models.Finding` and a PROBABILISTIC
  :class:`~core.db.models.ProbabilisticFinding` (tier separation, R4);
* one PENDING :class:`~core.db.models.AiSuggestion` (the R6 review queue has content);
* one R10 audit row recording the seed action itself.

It then runs the REAL Layer-4 modules over the persisted rows: it reconciles the timeline
(:mod:`modules.correlation.timeline`) read-only to confirm the ambiguity is produced, and projects
the case graph into Neo4j (:mod:`modules.correlation.graph`) so ``/graph`` / ``/correlations`` have
a real, tiered mirror to read.

Idempotency (and why it SKIPS rather than clear+reseed)
-------------------------------------------------------
Running twice must not duplicate. The demo case is detected up front; if it already exists the
Postgres seed is SKIPPED (and the derivable Neo4j mirror is simply re-projected, which is
idempotent MERGE). We deliberately do NOT clear+reseed: custody (R3) is append-only *at the
database level* — migration ``0004`` installs a trigger that RAISES on ``UPDATE``/``DELETE``/
``TRUNCATE`` for EVERY role including the table owner, and evidence/case foreign keys are
``ondelete=RESTRICT`` — so once a case has custody rows there is no role that can delete them.
Honouring R3 (never weaken a §2 rule) means the only correct idempotent path is detect-and-skip.
The demo data is synthetic, so nothing of value is lost by leaving the first seed in place.

Configuration (R7 — env only)
------------------------------
* ``DATABASE_URL`` (preferred) or ``APP_DATABASE_URL`` — the Postgres connection. The owner
  (``DATABASE_URL``) is used by preference: seeding legitimately INSERTs across every case table,
  the same admin footing migrations run on. Custody/audit INSERTs are permitted for both roles;
  neither may UPDATE/DELETE them (R3), which this script never attempts.
* ``NEO4J_URI`` / ``NEO4J_USER`` / ``NEO4J_PASSWORD`` — the graph mirror (via
  :meth:`~modules.correlation.graph.config.Neo4jConfig.from_env`). If Neo4j is unavailable the
  Postgres seed still stands and the failure is surfaced (never swallowed), because ``/graph``
  reads entities/relationships from Postgres regardless.
"""

from __future__ import annotations

import os
import sys
from datetime import UTC, datetime

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from core.audit.log import record_audit
from core.cases.models import Case
from core.db.models import (
    AiSuggestion,
    Entity,
    Evidence,
    Finding,
    ProbabilisticFinding,
    Relationship,
)
from core.db.session import engine_from_url as _engine_from_url
from core.db.session import session_factory
from core.evidence.custody import append_custody_entry
from core.evidence.models import CustodyAction
from modules.correlation.timeline import (
    AMBIGUITY_ASSUMED_TZ,
    CorrelationTimelineModule,
    PostgresTimelineSource,
    TimelineConfig,
    TimelineResult,
)
from scripts._env import load_env

# ---------------------------------------------------------------------------
# The single, fixed demo case. FIXED so the frontend/lab can hardcode a target.
# The number is deliberately distinct from the API integration test's case so
# the two never collide in a shared dev database.
# ---------------------------------------------------------------------------
DEMO_CASE_ID = 700001
DEMO_CASE_NUMBER = "QAIF-DEMO-2026-001"
DEMO_CASE_TITLE = "Demo — C2 beacon investigation (synthetic dev/lab case)"

# The actor recorded on the R10 audit row for the seed action, and the custody/entity provenance.
_SEED_ACTOR = "scripts.seed_case"


def _database_url() -> str:
    """The Postgres URL from the environment (R7); prefers the owner connection.

    Seeding INSERTs across every case table, so it runs on the same admin footing as migrations
    (``DATABASE_URL``). Falls back to the application role (``APP_DATABASE_URL``) — it too may
    INSERT custody/audit rows (it just cannot UPDATE/DELETE them, which this script never does).
    """
    url = os.environ.get("DATABASE_URL") or os.environ.get("APP_DATABASE_URL")
    if not url:
        raise SystemExit(
            "no database URL in the environment: set DATABASE_URL (preferred) or APP_DATABASE_URL "
            "(R7 — never hardcode a connection string)"
        )
    return url


def _existing_case(session: Session) -> Case | None:
    """Return the demo case if it is already seeded (matched by id OR its unique case_number)."""
    by_id = session.get(Case, DEMO_CASE_ID)
    if by_id is not None:
        return by_id
    return session.scalar(select(Case).where(Case.case_number == DEMO_CASE_NUMBER))


def seed_postgres(session: Session) -> None:
    """Persist the demo case's Postgres rows (adapted from the proven API integration ``_seed``).

    Assumes the case does NOT already exist — the caller checks first (append-only custody means
    this cannot be cleanly re-run over an existing case; see the module docstring). Flushes so ids
    are assigned; the caller owns the commit.
    """
    session.add(
        Case(
            id=DEMO_CASE_ID,
            case_number=DEMO_CASE_NUMBER,
            title=DEMO_CASE_TITLE,
            classification="restricted",
            opened_at=datetime(2026, 5, 1, 8, tzinfo=UTC),
            opened_by=_SEED_ACTOR,
        )
    )
    session.flush()

    # -- evidence (R2 hash) + append-only custody chain ACQUIRED -> ANALYZED (R3) --------------
    ev = Evidence(
        case_id=DEMO_CASE_ID,
        original_filename="capture.pcap",
        evidence_type="pcap",
        sha256="a" * 64,
        size_bytes=2048,
        storage_uri="s3://bucket/capture.pcap",
        storage_version_id="ver-1",
        acquired_at=datetime(2026, 5, 1, 7, tzinfo=UTC),
        acquired_at_original_tz="UTC",
        acquired_by=_SEED_ACTOR,
        source_description="host-42",
    )
    session.add(ev)
    session.flush()
    append_custody_entry(
        session,
        evidence_id=ev.id,
        case_id=DEMO_CASE_ID,
        action=CustodyAction.ACQUIRED,
        actor=_SEED_ACTOR,
        recorded_at=datetime(2026, 5, 1, 7, 10, tzinfo=UTC),
    )
    append_custody_entry(
        session,
        evidence_id=ev.id,
        case_id=DEMO_CASE_ID,
        action=CustodyAction.ANALYZED,
        actor="analyst",
        recorded_at=datetime(2026, 5, 1, 8, 30, tzinfo=UTC),
    )

    # -- entities across BOTH tiers (R4): confirmed Domain, probabilistic IP --------------------
    domain = Entity(
        case_id=DEMO_CASE_ID,
        entity_type="Domain",
        value="evil.example",
        normalized_value="evil.example",
        first_seen=datetime(2026, 5, 1, 9, tzinfo=UTC),
        first_seen_original_tz="UTC",
        last_seen=datetime(2026, 5, 1, 9, tzinfo=UTC),
        last_seen_original_tz="UTC",
        source_module="analysis.ioc",
        attributes={},
        confidence=None,  # confirmed
    )
    ip = Entity(
        case_id=DEMO_CASE_ID,
        entity_type="IP",
        value="203.0.113.9",
        normalized_value="203.0.113.9",
        first_seen=datetime(2026, 5, 1, 9, tzinfo=UTC),
        # The IP's source did NOT record a timezone. A blank/"unknown" marker is the honest way to
        # store that (R8 keeps the missing original as missing, never invented). The real timeline
        # module reads this and surfaces a genuine `assumed_tz` ambiguity — nothing is faked.
        first_seen_original_tz="unknown",
        last_seen=datetime(2026, 5, 1, 9, tzinfo=UTC),
        last_seen_original_tz="unknown",
        source_module="analysis.ioc",
        attributes={},
        confidence=0.6,  # probabilistic
    )
    session.add_all([domain, ip])
    session.flush()

    session.add(
        Relationship(
            case_id=DEMO_CASE_ID,
            source_entity_id=domain.id,
            target_entity_id=ip.id,
            # RESOLVED_TO is the canonical graph-contract relationship type (a Domain resolving to
            # an IP). The graph projection validates rel types against the contract enum, so the
            # seed must use the contract spelling for the Neo4j mirror to accept it.
            rel_type="RESOLVED_TO",
            observed_at=datetime(2026, 5, 1, 9, 30, tzinfo=UTC),
            observed_at_original_tz="UTC",
            source_module="analysis.ioc",
            evidence_id=ev.id,  # the relationship cites the evidence
            confidence=None,
        )
    )

    # -- findings SEPARATED by tier (R4): one confirmed, one probabilistic ----------------------
    session.add(
        Finding(
            case_id=DEMO_CASE_ID,
            evidence_id=ev.id,
            module_id="analysis.ioc",
            severity="high",
            title="Known-bad C2 domain contacted",
            description="Host resolved evil.example and beaconed.",
            observed_at=datetime(2026, 5, 1, 9, 40, tzinfo=UTC),
            observed_at_original_tz="UTC",
        )
    )
    session.add(
        ProbabilisticFinding(
            case_id=DEMO_CASE_ID,
            evidence_id=ev.id,
            module_id="analysis.classifier",
            severity="medium",
            title="Likely Conti-family sample",
            description="Classifier matched family strings.",
            observed_at=datetime(2026, 5, 1, 9, 45, tzinfo=UTC),
            observed_at_original_tz="UTC",
            confidence=0.82,
            method_description="string + import hashing",
            limitations="training set is partial",
        )
    )

    # -- one PENDING AI suggestion so the R6 review queue has content ---------------------------
    session.add(
        AiSuggestion(
            case_id=DEMO_CASE_ID,
            prompt_hash="c" * 64,
            output_text="Pivot on the shared infrastructure.",
            cited_evidence_ids=[ev.id],
            provider="groq",
            model_name="oss-120b",
            model_version="groq:oss-120b",
            reasoning="Two sources converge.",
            created_at=datetime(2026, 5, 1, 10, tzinfo=UTC),
            status="pending",
        )
    )

    # -- R10: the seed itself is a state-changing action; record who/what/when/where ------------
    record_audit(
        session,
        actor=_SEED_ACTOR,
        action="case.seed",
        target=f"case:{DEMO_CASE_ID}",
        case_id=DEMO_CASE_ID,
        occurred_at=datetime.now(UTC),
        details="synthetic dev/lab demo case seeded via scripts.seed_case",
    )
    session.flush()


def reconcile_timeline(session: Session) -> TimelineResult:
    """Run the REAL timeline module over the seeded rows (read-only) to confirm the ambiguity."""
    config = TimelineConfig()
    source = PostgresTimelineSource(session, config)
    return CorrelationTimelineModule(source, config).reconcile_case(DEMO_CASE_ID)


def project_graph() -> tuple[int, int]:
    """Project the case graph into Neo4j via the real 4.1 projection; return ``(nodes, edges)``.

    Uses ``rebuild_case`` (clear + re-project) so the mirror is exactly this case with no stale
    nodes — the graph is a rebuildable projection of Postgres (custody/audit stay authoritative
    there, R3/R10), so wiping and re-deriving it is safe and idempotent. Opens its OWN short-lived
    session/engine and closes the Neo4j driver afterwards.
    """
    from modules.correlation.graph import (
        CorrelationGraphModule,
        Neo4jConfig,
        PostgresGraphSource,
    )
    from modules.correlation.graph.neo4j_backend import Neo4jGraphBackend

    neo4j_config = Neo4jConfig.from_env()
    backend = Neo4jGraphBackend(neo4j_config)
    engine = _engine_from_url(_database_url())
    try:
        with session_factory(engine)() as session:
            module = CorrelationGraphModule(PostgresGraphSource(session), backend, neo4j_config)
            report = module.rebuild_case(DEMO_CASE_ID)
        return len(report.plan.nodes), len(report.plan.edges)
    finally:
        backend.close()
        engine.dispose()


def _finding_counts(session: Session) -> tuple[int, int]:
    """Return ``(confirmed, probabilistic)`` finding counts for the demo case (for the summary)."""
    confirmed = session.scalar(
        select(func.count()).select_from(Finding).where(Finding.case_id == DEMO_CASE_ID)
    )
    probabilistic = session.scalar(
        select(func.count())
        .select_from(ProbabilisticFinding)
        .where(ProbabilisticFinding.case_id == DEMO_CASE_ID)
    )
    return int(confirmed or 0), int(probabilistic or 0)


def _print_summary(
    *,
    seeded: bool,
    timeline: TimelineResult,
    confirmed_findings: int,
    probabilistic_findings: int,
    graph_nodes: int | None,
    graph_edges: int | None,
    graph_error: str | None,
) -> None:
    """Print the case id + a one-block, human-readable summary of what is in the demo case."""
    ambiguities = timeline.probabilistic_findings
    assumed_tz = sum(1 for f in ambiguities if f.kind == AMBIGUITY_ASSUMED_TZ)
    action = "SEEDED" if seeded else "ALREADY PRESENT — Postgres seed SKIPPED (append-only, R3)"

    if graph_error is not None:
        graph_line = f"NOT projected — {graph_error}"
    else:
        graph_line = f"projected to Neo4j — {graph_nodes} node(s), {graph_edges} edge(s), tiered"

    lines = [
        "",
        "=" * 70,
        f"QAIF demo case {action}",
        "-" * 70,
        f"  case_id      : {DEMO_CASE_ID}",
        f"  case_number  : {DEMO_CASE_NUMBER}",
        f"  title        : {DEMO_CASE_TITLE}",
        "-" * 70,
        "  evidence     : 1 pcap — SHA-256 recorded (R2), custody ACQUIRED->ANALYZED (R3)",
        "  entities     : 2 — 1 confirmed Domain, 1 probabilistic IP (both tiers, R4)",
        "  relationships: 1 — RESOLVED_TO, evidence-cited",
        f"  findings     : {confirmed_findings} confirmed + {probabilistic_findings} "
        "probabilistic (tiers separated, R4)",
        "  suggestions  : 1 pending AI suggestion (R6 review queue)",
        f"  timeline     : {len(timeline.events)} event(s), {len(ambiguities)} ambiguity(ies) "
        f"surfaced ({assumed_tz} assumed_tz)",
        f"  graph        : {graph_line}",
        "-" * 70,
        f"  Load in the frontend / API:  case {DEMO_CASE_ID}",
        "=" * 70,
        "",
    ]
    print("\n".join(lines))  # noqa: T201 — this IS the operator-facing output


def main() -> int:
    """Seed (or detect) the demo case, project its graph, and print the case id + summary."""
    load_env()  # so `python -m scripts.seed_case` / `make seed` pick up the local .env (dev, R7)
    engine = _engine_from_url(_database_url())
    graph_error: str | None = None
    graph_nodes: int | None = None
    graph_edges: int | None = None
    try:
        with session_factory(engine)() as session:
            existing = _existing_case(session)
            seeded = existing is None
            if seeded:
                seed_postgres(session)
                session.commit()

            timeline = reconcile_timeline(session)
            confirmed_findings, probabilistic_findings = _finding_counts(session)
    finally:
        engine.dispose()

    # Neo4j mirror is derived from Postgres — project it in its own session. A projection failure
    # is surfaced (never swallowed), but is not fatal: the Postgres seed stands and `/graph` reads
    # entities/relationships straight from Postgres regardless.
    try:
        graph_nodes, graph_edges = project_graph()
    except Exception as exc:  # noqa: BLE001 — surfaced below, not silently swallowed
        graph_error = f"{type(exc).__name__}: {exc}"

    _print_summary(
        seeded=seeded,
        timeline=timeline,
        confirmed_findings=confirmed_findings,
        probabilistic_findings=probabilistic_findings,
        graph_nodes=graph_nodes,
        graph_edges=graph_edges,
        graph_error=graph_error,
    )
    # Exit non-zero ONLY if the graph projection was requested but failed, so the operator notices.
    return 1 if graph_error is not None else 0


if __name__ == "__main__":
    sys.exit(main())
