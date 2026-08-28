"""Real-Postgres integration test for the timeline reconciliation, co-located under the module.

Collected by ``pytest modules/correlation/timeline -m integration`` (module-scoped) and the global
``pytest -m integration`` via ``testpaths``. It SEEDS a multi-source event set for one case in a
real migrated Postgres, reconciles it through :class:`PostgresTimelineSource`, and asserts on real
data that the timeline assembles, all four ambiguity kinds fire, R8 originals are preserved, and
events link to real entity ids. Everything is seeded inside a transaction and rolled back on
teardown, so it never touches committed data. It skips (never fails) when no database is reachable.
"""

from __future__ import annotations

from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path

import pytest
from sqlalchemy.orm import Session, sessionmaker

from core.db.session import engine_from_url
from modules.correlation.timeline import (
    AMBIGUITY_ASSUMED_TZ,
    AMBIGUITY_CLOCK_SKEW,
    AMBIGUITY_PRECISION_OVERLAP,
    AMBIGUITY_TIE,
    FINDING_SUMMARY,
    CorrelationTimelineModule,
    PostgresTimelineSource,
    TimelineConfig,
)

_REPO_ROOT = Path(__file__).resolve().parents[4]


def _db_url() -> str | None:
    import os

    return os.environ.get("QAIF_TEST_DATABASE_URL") or os.environ.get("DATABASE_URL")


@pytest.fixture
def seeded_session() -> Iterator[Session]:
    """A migrated Postgres session in a rolled-back transaction (seed then teardown, non-destructive)."""  # noqa: E501
    url = _db_url()
    if not url:
        pytest.skip("set QAIF_TEST_DATABASE_URL/DATABASE_URL to run the live timeline test")
    from alembic import command
    from alembic.config import Config

    engine = engine_from_url(url)
    try:
        config = Config(str(_REPO_ROOT / "alembic.ini"))
        config.set_main_option("sqlalchemy.url", url)
        command.upgrade(config, "head")  # idempotent; ensures the schema exists
        connection = engine.connect()
    except Exception as exc:  # noqa: BLE001 — any connect/migrate failure => skip, never fail
        engine.dispose()
        pytest.skip(f"postgres unreachable/not migratable: {exc}")
    transaction = connection.begin()
    session = sessionmaker(bind=connection, join_transaction_mode="create_savepoint")()
    try:
        yield session
    finally:
        session.close()
        transaction.rollback()  # discard everything seeded — never touches committed data
        connection.close()
        engine.dispose()


def _seed_case(session: Session) -> tuple[int, int, int]:
    """Seed one case whose events exercise all four ambiguity kinds. Returns (case, a_id, b_id)."""
    from core.cases.models import Case
    from core.db.models import (
        Entity,
        Evidence,
        ProbabilisticFinding,
        Relationship,
    )

    case = Case(
        case_number="TL-IT-1",
        title="timeline integration",
        classification="test",
        opened_at=datetime(2026, 3, 1, 8, 0, 0, tzinfo=UTC),
        opened_by="tester",
    )
    session.add(case)
    session.flush()

    evidence = Evidence(
        case_id=case.id,
        original_filename="cap.pcap",
        evidence_type="pcap",
        sha256="a" * 64,
        size_bytes=1,
        storage_uri="s3://x/y",
        acquired_at=datetime(2026, 3, 1, 8, 0, 0, tzinfo=UTC),
        acquired_at_original_tz="UTC",
        acquired_by="tester",
    )
    session.add(evidence)
    session.flush()

    # Two entities first-seen at the IDENTICAL instant from DIFFERENT sources -> TIE.
    entity_a = Entity(
        case_id=case.id,
        entity_type="Wallet",
        value="0xAAA",
        normalized_value="0xaaa",
        first_seen=datetime(2026, 3, 1, 10, 0, 0, tzinfo=UTC),
        first_seen_original_tz="UTC",
        last_seen=datetime(2026, 3, 1, 10, 0, 0, tzinfo=UTC),
        last_seen_original_tz="UTC",
        source_module="analysis.crypto",
        attributes={},
    )
    entity_b = Entity(
        case_id=case.id,
        entity_type="IP",
        value="1.2.3.4",
        normalized_value="1.2.3.4",
        first_seen=datetime(2026, 3, 1, 10, 0, 0, tzinfo=UTC),
        first_seen_original_tz="UTC",
        last_seen=datetime(2026, 3, 1, 10, 0, 0, tzinfo=UTC),
        last_seen_original_tz="UTC",
        source_module="ingestion.network",
        attributes={},
    )
    session.add_all([entity_a, entity_b])
    session.flush()

    # A relationship 1s later from analysis.crypto with an UNRECORDED tz -> ASSUMED TZ, and it is
    # 1s from entity_b's network event (different source) -> CLOCK SKEW. It links real entity ids.
    session.add(
        Relationship(
            case_id=case.id,
            source_entity_id=entity_a.id,
            target_entity_id=entity_b.id,
            rel_type="FUNDED",
            observed_at=datetime(2026, 3, 1, 10, 0, 1, tzinfo=UTC),
            observed_at_original_tz="unknown",
            source_module="analysis.crypto",
            evidence_id=evidence.id,
            confidence=0.9,
        )
    )
    # Two darkweb probabilistic findings on the SAME day (day-precision) -> PRECISION OVERLAP.
    for title in ("leak-a", "leak-b"):
        session.add(
            ProbabilisticFinding(
                case_id=case.id,
                evidence_id=evidence.id,
                module_id="ingestion.darkweb",
                severity="info",
                title=title,
                description="claim",
                observed_at=datetime(2026, 3, 5, 0, 0, 0, tzinfo=UTC),
                observed_at_original_tz="UTC",
                confidence=0.5,
                method_description="mirror",
                limitations="self-reported",
            )
        )
    session.flush()
    return case.id, entity_a.id, entity_b.id


@pytest.mark.integration
def test_integration_reconcile_real_multi_source_events(seeded_session: Session) -> None:
    case_id, entity_a_id, entity_b_id = _seed_case(seeded_session)

    config = TimelineConfig(
        skew_threshold_seconds=2.0, source_precision={"ingestion.darkweb": "day"}
    )
    module = CorrelationTimelineModule(PostgresTimelineSource(seeded_session, config), config)
    result = module.reconcile_case(case_id)

    # The timeline assembles from real rows across multiple tables, ordered on UTC.
    assert len(result.events) >= 6
    utcs = [e.utc for e in result.events]
    assert utcs == sorted(utcs), "events are ordered on UTC"

    # All FOUR ambiguity kinds fire on real data — each surfaced, not resolved.
    assert result.findings_of_kind(AMBIGUITY_TIE), "identical-UTC cross-source events -> tie"
    assert result.findings_of_kind(AMBIGUITY_ASSUMED_TZ), "unrecorded-tz relationship -> assumed tz"
    assert result.findings_of_kind(AMBIGUITY_PRECISION_OVERLAP), (
        "same-day day-precision -> indeterminate"
    )
    assert result.findings_of_kind(AMBIGUITY_CLOCK_SKEW), "sub-threshold cross-source gap -> skew"
    # R4 separation: ambiguity findings are probabilistic; the summary is confirmed.
    assert all(f.output_type == "probabilistic" for f in result.probabilistic_findings)
    summary = result.findings_of_kind(FINDING_SUMMARY)[0]
    assert summary.output_type == "confirmed" and summary.confidence is None

    # R8: every event keeps BOTH its UTC and its original (recorded zone, or explicitly-missing).
    for event in result.events:
        assert event.utc.tzinfo is not None and event.original_local
        if event.tz_assumed:
            assert event.original_tz is None and event.assumed_tz is not None
        else:
            assert event.original_tz is not None

    # Entity linkage by Postgres id: the relationship event references the REAL seeded entity ids
    # (the same ids 4.1 projects onto graph nodes), so timeline and graph join on id.
    rel_event = next(e for e in result.events if e.event_kind == "relationship")
    assert set(rel_event.entity_ids) == {entity_a_id, entity_b_id}
    # A pure-activity event (evidence acquisition) is present with NO linked entity (recorded).
    acquired = next(e for e in result.events if e.event_kind == "evidence.acquired")
    assert acquired.entity_ids == () and acquired.has_linked_entity is False

    print(  # noqa: T201 — surfaces live counts in `pytest -rP`
        f"\n[live timeline] case={case_id} events={len(result.events)} "
        f"tie={len(result.findings_of_kind(AMBIGUITY_TIE))} "
        f"assumed_tz={len(result.findings_of_kind(AMBIGUITY_ASSUMED_TZ))} "
        f"precision={len(result.findings_of_kind(AMBIGUITY_PRECISION_OVERLAP))} "
        f"skew={len(result.findings_of_kind(AMBIGUITY_CLOCK_SKEW))}"
    )
