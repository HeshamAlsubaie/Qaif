"""Real integration test for the shadow agent: real Groq + real Neo4j + real Postgres.

Collected by ``pytest modules/agent -m integration`` and the global ``pytest -m integration``. It
seeds a case (with deliberately SENSITIVE entity values) into real Postgres, projects it into real
Neo4j via 4.1, runs the REAL agent against real Groq, and asserts:

* the outbound payload that crossed the network contained NONE of the seeded sensitive values
  (sanitization holds on real data — R9); and
* any suggestions Groq returned persisted to ``ai_suggestions`` as probabilistic / status=pending /
  machine-inferred / provider-tagged (R4/R6).

Skips (never fails) when GROQ_API_KEY, Neo4j, or Postgres is unavailable, or if Groq itself is
unreachable/throttled on the day. All Postgres data is seeded in a rolled-back transaction and the
Neo4j test case is cleared on teardown — committed data is untouched.
"""

from __future__ import annotations

import os
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path

import pytest
from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from core.db.session import engine_from_url
from modules.agent import (
    AgentConfig,
    AiSuggestionStore,
    CaseReader,
    ShadowAgentModule,
    build_provider,
)
from modules.correlation.graph import CorrelationGraphModule, Neo4jConfig, PostgresGraphSource
from modules.correlation.graph.neo4j_backend import Neo4jGraphBackend
from modules.correlation.timeline import PostgresTimelineSource, TimelineConfig

_REPO_ROOT = Path(__file__).resolve().parents[3]
_IT_CASE = 990301

# Sensitive values seeded into the case — must NEVER appear in the outbound payload.
_VICTIM = "SECRETVICTIMACMECORP"
_VICTIM2 = "CONFIDENTIALBETALLC"
_WALLET = "0xSECRETWALLETdeadbeef00"
_SENSITIVE = (_VICTIM, _VICTIM2, _WALLET)


def _db_url() -> str | None:
    return os.environ.get("QAIF_TEST_DATABASE_URL") or os.environ.get("DATABASE_URL")


@pytest.fixture
def pg_session() -> Iterator[Session]:
    url = _db_url()
    if not url:
        pytest.skip("set QAIF_TEST_DATABASE_URL/DATABASE_URL to run the live agent test")
    from alembic import command
    from alembic.config import Config

    engine = engine_from_url(url)
    try:
        config = Config(str(_REPO_ROOT / "alembic.ini"))
        config.set_main_option("sqlalchemy.url", url)
        command.upgrade(config, "head")
        connection = engine.connect()
    except Exception as exc:  # noqa: BLE001 — any connect/migrate failure => skip
        engine.dispose()
        pytest.skip(f"postgres unreachable/not migratable: {exc}")
    transaction = connection.begin()
    session = sessionmaker(bind=connection, join_transaction_mode="create_savepoint")()
    try:
        yield session
    finally:
        session.close()
        transaction.rollback()
        connection.close()
        engine.dispose()


@pytest.fixture
def neo4j_backend() -> Iterator[Neo4jGraphBackend]:
    from neo4j.exceptions import Neo4jError, ServiceUnavailable

    try:
        config = Neo4jConfig.from_env()
    except ValueError:
        pytest.skip("set NEO4J_URI/NEO4J_USER/NEO4J_PASSWORD to run the live agent test")
    backend = Neo4jGraphBackend(config)
    try:
        backend.ensure_schema()
        backend.clear_case(_IT_CASE)
    except (ServiceUnavailable, Neo4jError, OSError) as exc:
        backend.close()
        pytest.skip(f"neo4j unreachable/unauthorized: {exc}")
    try:
        yield backend
    finally:
        backend.clear_case(_IT_CASE)
        backend.close()


def _seed(session: Session) -> None:
    from core.cases.models import Case
    from core.db.models import Entity, Evidence, Relationship

    session.add(
        Case(
            id=_IT_CASE,
            case_number="AGENT-IT-1",
            title="agent integration",
            classification="test",
            opened_at=datetime(2026, 5, 1, 8, 0, 0, tzinfo=UTC),
            opened_by="tester",
        )
    )
    session.flush()
    evidence = Evidence(
        case_id=_IT_CASE,
        original_filename="c.pcap",
        evidence_type="pcap",
        sha256="a" * 64,
        size_bytes=1,
        storage_uri="s3://x/y",
        acquired_at=datetime(2026, 5, 1, 7, tzinfo=UTC),
        acquired_at_original_tz="UTC",
        acquired_by="tester",
    )
    session.add(evidence)
    session.flush()
    wallet = Entity(
        case_id=_IT_CASE,
        entity_type="Wallet",
        value=_WALLET,
        normalized_value=_WALLET.lower(),
        first_seen=datetime(2026, 5, 1, 9, tzinfo=UTC),
        first_seen_original_tz="UTC",
        last_seen=datetime(2026, 5, 1, 9, tzinfo=UTC),
        last_seen_original_tz="UTC",
        source_module="analysis.crypto",
        attributes={},
        confidence=0.9,
    )
    org_a = Entity(
        case_id=_IT_CASE,
        entity_type="VictimOrg",
        value=_VICTIM,
        normalized_value=_VICTIM.lower(),
        first_seen=datetime(2026, 5, 1, 10, 0, 0, tzinfo=UTC),
        first_seen_original_tz="UTC",
        last_seen=datetime(2026, 5, 1, 10, 0, 0, tzinfo=UTC),
        last_seen_original_tz="UTC",
        source_module="analysis.crypto",
        attributes={},
        confidence=0.5,
    )
    org_b = Entity(
        case_id=_IT_CASE,
        entity_type="VictimOrg",
        value=_VICTIM2,
        normalized_value=_VICTIM2.lower(),
        first_seen=datetime(2026, 5, 1, 10, 0, 1, tzinfo=UTC),
        first_seen_original_tz="UTC",
        last_seen=datetime(2026, 5, 1, 10, 0, 1, tzinfo=UTC),
        last_seen_original_tz="UTC",
        source_module="ingestion.darkweb",
        attributes={},
        confidence=0.5,
    )
    session.add_all([wallet, org_a, org_b])
    session.flush()
    session.add_all(
        [
            Relationship(
                case_id=_IT_CASE,
                source_entity_id=org_a.id,
                target_entity_id=wallet.id,
                rel_type="FUNDED",
                observed_at=datetime(2026, 5, 1, 11, tzinfo=UTC),
                observed_at_original_tz="UTC",
                source_module="analysis.crypto",
                evidence_id=evidence.id,
                confidence=0.9,
            ),
            Relationship(
                case_id=_IT_CASE,
                source_entity_id=org_b.id,
                target_entity_id=wallet.id,
                rel_type="FUNDED",
                observed_at=datetime(2026, 5, 1, 11, 0, 30, tzinfo=UTC),
                observed_at_original_tz="UTC",
                source_module="ingestion.darkweb",
                evidence_id=evidence.id,
                confidence=0.5,
            ),
        ]
    )
    session.flush()


class _CannedProvider:
    """A deterministic stand-in model — no network. Lets the FULL pipeline (real Neo4j+Postgres,
    real ai_suggestions writes + DB CHECK constraints) run without a reachable cloud."""

    provider_name = "groq"
    model_name = "canned-test-model"

    def __init__(self) -> None:
        self.seen_user = ""

    def generate(self, system: str, user: str) -> str:
        self.seen_user = user
        return (
            '{"suggestions": [{"lead": "Investigate the shared strong-identity entity linking E1 '
            'and E2 across two sources.", "reasoning": "Two victim-org tokens converge on one '
            'wallet with timeline co-occurrence."}]}'
        )


def _assert_no_sensitive(text: str) -> None:
    for sensitive in _SENSITIVE:
        assert sensitive not in text, f"sensitive value egressed: {sensitive!r}"


@pytest.mark.integration
def test_integration_agent_pipeline_on_real_neo4j_and_postgres(
    pg_session: Session, neo4j_backend: Neo4jGraphBackend
) -> None:
    """Full agent pipeline on REAL Neo4j + REAL Postgres (model mocked): sanitize on real data +
    persist real ai_suggestions rows that satisfy the DB's R4/R6 CHECK constraints."""
    _seed(pg_session)
    CorrelationGraphModule(
        PostgresGraphSource(pg_session), neo4j_backend, Neo4jConfig.from_env()
    ).project_case(_IT_CASE)

    config = AgentConfig(provider="groq", groq_api_key="unused")  # pragma: allowlist secret
    reader = CaseReader(neo4j_backend, PostgresTimelineSource(pg_session, TimelineConfig()))
    provider = _CannedProvider()
    agent = ShadowAgentModule(reader, provider, AiSuggestionStore(pg_session), config)

    run = agent.suggest_for_case(_IT_CASE)

    # R9 on REAL data: neither the recorded outbound nor what the provider received leaked a value.
    _assert_no_sensitive(run.outbound_payload)
    _assert_no_sensitive(provider.seen_user)

    # R4/R6: the rows landed in real ai_suggestions and satisfy the DB CHECK constraints.
    from core.db.models import AiSuggestion

    rows = pg_session.scalars(select(AiSuggestion).where(AiSuggestion.case_id == _IT_CASE)).all()
    assert rows, "suggestions were persisted to ai_suggestions on real Postgres"
    for row in rows:
        assert row.output_type == "probabilistic"  # DB CHECK also forbids anything else
        assert row.machine_inferred is True  # DB CHECK also forbids false
        assert row.status == "pending"  # awaits human review (R6)
        assert row.provider == "groq" and row.model_name
        assert len(row.cited_evidence_ids) >= 1  # grounded in real evidence
    print(  # noqa: T201 — surfaces live counts in `pytest -rP`
        f"\n[live agent pipeline] case={_IT_CASE} suggestions={len(rows)} "
        f"payload_bytes={len(run.outbound_payload.encode('utf-8'))} sanitized=OK"
    )


@pytest.mark.integration
def test_integration_agent_real_groq_egress(
    pg_session: Session, neo4j_backend: Neo4jGraphBackend
) -> None:
    """The REAL Groq cloud path with json_mode: sanitize on real data + a live model call that
    now returns PARSEABLE JSON (structured output), persisted to ai_suggestions. Skips only if Groq
    is unreachable/blocked/throttled; the sanitization proof still runs on real data first."""
    if not os.environ.get("GROQ_API_KEY"):
        pytest.skip("set GROQ_API_KEY to run the live Groq test")
    _seed(pg_session)
    CorrelationGraphModule(
        PostgresGraphSource(pg_session), neo4j_backend, Neo4jConfig.from_env()
    ).project_case(_IT_CASE)

    # Uses the current default model (openai/gpt-oss-120b) with json_mode ON so the model is
    # CONSTRAINED to return a parseable JSON object (no more prose-instead-of-JSON). GROQ_MODEL
    # overrides the model without a code change when Groq next deprecates one.
    config = AgentConfig(
        provider="groq",
        groq_api_key=os.environ["GROQ_API_KEY"],
        groq_model=os.environ.get("GROQ_MODEL") or AgentConfig().groq_model,
        json_mode=True,
    )
    reader = CaseReader(neo4j_backend, PostgresTimelineSource(pg_session, TimelineConfig()))
    agent = ShadowAgentModule(reader, build_provider(config), AiSuggestionStore(pg_session), config)

    run = agent.suggest_for_case(_IT_CASE)
    _assert_no_sensitive(run.outbound_payload)  # R9 holds even when Groq then fails
    if not run.stored:
        # A genuine egress block/throttle skips; json_mode means "parsed nothing" should NOT recur.
        pytest.skip(f"groq unreachable/blocked/unusable this run: {run.error}")

    # The live model returned PARSEABLE suggestions that persisted to ai_suggestions (R4/R6).
    from core.db.models import AiSuggestion

    rows = pg_session.scalars(select(AiSuggestion).where(AiSuggestion.case_id == _IT_CASE)).all()
    assert rows, "parsed suggestions persisted to ai_suggestions"
    assert all(s.suggestion.output_type == "probabilistic" for s in run.stored)
    for row in rows:
        assert row.output_type == "probabilistic" and row.machine_inferred is True
        assert row.status == "pending" and row.provider == "groq"
        assert len(row.cited_evidence_ids) >= 1
        assert row.output_text.strip()  # a real, parsed lead — not empty, not prose-that-failed
    print(  # noqa: T201
        f"\n[live groq] case={_IT_CASE} model={config.groq_model} "
        f"suggestions={len(run.stored)} sanitized=OK"
    )


@pytest.mark.integration
def test_integration_qaif_agent_role_is_select_only_on_the_case(pg_session: Session) -> None:
    """R5 at the DB privilege level (real Postgres): the ``qaif_agent`` role (migration 0006) can
    SELECT the case but is PHYSICALLY denied any write to evidence — not application logic, the
    grant is the guarantee. Uses the ephemeral DB only; the role is reset on teardown."""
    from sqlalchemy import text as sqltext
    from sqlalchemy.engine import make_url

    url = _db_url()
    assert url is not None
    owner = engine_from_url(url).execution_options(isolation_level="AUTOCOMMIT")
    with owner.connect() as conn:
        conn.execute(sqltext("ALTER ROLE qaif_agent LOGIN PASSWORD 'agentpw'"))  # noqa: S608
    agent_url = make_url(url).set(username="qaif_agent", password="agentpw")  # noqa: S106  # pragma: allowlist secret
    # AUTOCOMMIT so each denied statement is its own transaction (a failure won't poison the next).
    agent_engine = engine_from_url(
        agent_url.render_as_string(hide_password=False)
    ).execution_options(isolation_level="AUTOCOMMIT")
    try:
        with agent_engine.connect() as agent_conn:
            # SELECT on the case tables is allowed (the agent reads the case, R5).
            agent_conn.execute(sqltext("SELECT id FROM evidence LIMIT 1"))
            agent_conn.execute(sqltext("SELECT id FROM entities LIMIT 1"))
            # INSERT/UPDATE/DELETE on evidence is DENIED at the privilege level — no write path.
            for statement in (
                "INSERT INTO evidence (case_id, original_filename, evidence_type, sha256, "
                "size_bytes, storage_uri, acquired_at, acquired_at_original_tz, acquired_by) "
                "VALUES (1,'x','y','z',1,'s', now(),'UTC','t')",
                "UPDATE evidence SET size_bytes = 0",
                "DELETE FROM evidence",
            ):
                with pytest.raises(Exception) as excinfo:  # noqa: PT011
                    agent_conn.execute(sqltext(statement))  # noqa: S608
                assert "permission denied" in str(excinfo.value).lower()
    finally:
        with owner.connect() as conn:
            conn.execute(sqltext("ALTER ROLE qaif_agent NOLOGIN"))
        agent_engine.dispose()
        owner.dispose()
    print("\n[live R5] qaif_agent: SELECT on case OK; INSERT/UPDATE/DELETE evidence DENIED")  # noqa: T201
