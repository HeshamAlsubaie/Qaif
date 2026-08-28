"""Real integration test for the case report (``report.case``) on REAL Postgres.

Collected by ``pytest modules/report -m integration`` and the global ``pytest -m integration``. It
seeds a genuine case into real Postgres — evidence with real hash-chained custody entries (R2/R3),
a confirmed finding AND a probabilistic finding in their SEPARATE tables (R4), entities +
relationships (evidence grounding), an AI suggestion (pending + a human-approved one, R6), and audit
rows (R10) — then generates the report and asserts:

* the JSON validates against its own reproducible integrity hash and is byte-identical on re-render
  (canonical/deterministic — same case -> same hash);
* the PDF is a valid PDF derived from that JSON;
* confirmed findings each cite real evidence and never bleed into the probabilistic section;
* AI suggestions are isolated + marked unverified; a timeline ambiguity is shown; and
* generating the report changes NO row in the database (read-only), proven by before/after counts.

Skips (never fails) when Postgres is unavailable. All data is seeded in a rolled-back transaction —
committed data is untouched.
"""

from __future__ import annotations

import os
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path

import pytest
from sqlalchemy import func, select
from sqlalchemy.orm import Session, sessionmaker

from core.db.session import engine_from_url
from modules.report import (
    CorrelationItem,
    ReportCaseModule,
    ReportMeta,
    TimelineAmbiguity,
    TimelineEventItem,
    render_json,
    verify_report,
)

_REPO_ROOT = Path(__file__).resolve().parents[3]
_IT_CASE = 990601
_META = ReportMeta(
    generated_at=datetime(2026, 6, 1, 12, 0, 0, tzinfo=UTC),
    qaif_version="itest",
    qaif_commit="deadbeef",
)


def _db_url() -> str | None:
    return os.environ.get("QAIF_TEST_DATABASE_URL") or os.environ.get("DATABASE_URL")


@pytest.fixture
def pg_session() -> Iterator[Session]:
    url = _db_url()
    if not url:
        pytest.skip("set QAIF_TEST_DATABASE_URL/DATABASE_URL to run the live report test")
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


def _seed(session: Session) -> dict[str, int]:
    from core.audit.models import AuditLog
    from core.cases.models import Case
    from core.db.models import (
        AiSuggestion,
        Entity,
        Evidence,
        Finding,
        ProbabilisticFinding,
        Relationship,
    )
    from core.evidence.custody import append_custody_entry
    from core.evidence.models import CustodyAction

    session.add(
        Case(
            id=_IT_CASE,
            case_number="REPORT-IT-1",
            title="report integration",
            classification="restricted",
            opened_at=datetime(2026, 5, 1, 8, 0, 0, tzinfo=UTC),
            opened_by="tester",
        )
    )
    session.flush()

    ev1 = Evidence(
        case_id=_IT_CASE,
        original_filename="capture.pcap",
        evidence_type="pcap",
        sha256="a" * 64,
        size_bytes=2048,
        storage_uri="s3://bucket/capture.pcap",
        storage_version_id="ver-1",
        acquired_at=datetime(2026, 5, 1, 7, tzinfo=UTC),
        acquired_at_original_tz="UTC",
        acquired_by="tester",
        source_description="host-42",
    )
    ev2 = Evidence(
        case_id=_IT_CASE,
        original_filename="sample.bin",
        evidence_type="file",
        sha256="b" * 64,
        size_bytes=4096,
        storage_uri="s3://bucket/sample.bin",
        storage_version_id="ver-2",
        acquired_at=datetime(2026, 5, 1, 7, 5, tzinfo=UTC),
        acquired_at_original_tz="UTC",
        acquired_by="tester",
        source_description="host-42",
    )
    session.add_all([ev1, ev2])
    session.flush()

    # Real hash-chained custody entries (so verify_chain passes in the report).
    for ev in (ev1, ev2):
        append_custody_entry(
            session,
            evidence_id=ev.id,
            case_id=_IT_CASE,
            action=CustodyAction.ACQUIRED,
            actor="tester",
            recorded_at=datetime(2026, 5, 1, 7, 10, tzinfo=UTC),
        )
        append_custody_entry(
            session,
            evidence_id=ev.id,
            case_id=_IT_CASE,
            action=CustodyAction.ANALYZED,
            actor="analyst",
            recorded_at=datetime(2026, 5, 1, 8, 30, tzinfo=UTC),
        )

    domain = Entity(
        case_id=_IT_CASE,
        entity_type="Domain",
        value="evil.example",
        normalized_value="evil.example",
        first_seen=datetime(2026, 5, 1, 9, tzinfo=UTC),
        first_seen_original_tz="UTC",
        last_seen=datetime(2026, 5, 1, 9, tzinfo=UTC),
        last_seen_original_tz="UTC",
        source_module="analysis.ioc",
        attributes={},
    )
    ip = Entity(
        case_id=_IT_CASE,
        entity_type="IP",
        value="203.0.113.9",
        normalized_value="203.0.113.9",
        first_seen=datetime(2026, 5, 1, 9, tzinfo=UTC),
        first_seen_original_tz="UTC",
        last_seen=datetime(2026, 5, 1, 9, tzinfo=UTC),
        last_seen_original_tz="UTC",
        source_module="analysis.ioc",
        attributes={},
        confidence=0.6,
    )
    session.add_all([domain, ip])
    session.flush()

    session.add(
        Relationship(
            case_id=_IT_CASE,
            source_entity_id=domain.id,
            target_entity_id=ip.id,
            rel_type="RESOLVES_TO",
            observed_at=datetime(2026, 5, 1, 9, 30, tzinfo=UTC),
            observed_at_original_tz="UTC",
            source_module="analysis.ioc",
            evidence_id=ev1.id,
            confidence=None,
        )
    )
    session.add(
        Finding(
            case_id=_IT_CASE,
            evidence_id=ev1.id,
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
            case_id=_IT_CASE,
            evidence_id=ev2.id,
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
    session.add_all(
        [
            AiSuggestion(
                case_id=_IT_CASE,
                prompt_hash="c" * 64,
                output_text="Pivot on the shared infrastructure.",
                cited_evidence_ids=[ev1.id],
                provider="groq",
                model_name="oss-120b",
                model_version="2026-05",
                reasoning="Two sources converge.",
                created_at=datetime(2026, 5, 1, 10, tzinfo=UTC),
                status="pending",
            ),
            AiSuggestion(
                case_id=_IT_CASE,
                prompt_hash="d" * 64,
                output_text="Approved lead: correlate with case 7.",
                cited_evidence_ids=[ev2.id],
                provider="groq",
                model_name="oss-120b",
                model_version="2026-05",
                reasoning="Reviewer agreed.",
                created_at=datetime(2026, 5, 1, 10, 5, tzinfo=UTC),
                status="accepted",
                reviewed_by="lead.investigator",
                reviewed_at=datetime(2026, 5, 1, 11, tzinfo=UTC),
            ),
        ]
    )
    session.add_all(
        [
            AuditLog(
                actor="tester",
                action="case.create",
                target=f"case:{_IT_CASE}",
                case_id=_IT_CASE,
                occurred_at=datetime(2026, 5, 1, 8, tzinfo=UTC),
                occurred_at_original_tz="UTC",
                request_id="req-1",
                ip_address="10.0.0.2",
            ),
            AuditLog(
                actor="tester",
                action="evidence.ingest",
                target=f"evidence:{ev1.id}",
                case_id=_IT_CASE,
                occurred_at=datetime(2026, 5, 1, 8, 15, tzinfo=UTC),
                occurred_at_original_tz="UTC",
                request_id="req-2",
                ip_address="10.0.0.2",
            ),
        ]
    )
    session.flush()
    return {"ev1": ev1.id, "ev2": ev2.id, "domain": domain.id, "ip": ip.id}


def _row_counts(session: Session) -> dict[str, int]:
    from core.audit.models import AuditLog
    from core.db.models import (
        AiSuggestion,
        Entity,
        Evidence,
        Finding,
        ProbabilisticFinding,
        Relationship,
    )
    from core.evidence.models import ChainOfCustody

    tables = {
        "evidence": Evidence,
        "entities": Entity,
        "relationships": Relationship,
        "findings": Finding,
        "probabilistic_findings": ProbabilisticFinding,
        "ai_suggestions": AiSuggestion,
        "custody": ChainOfCustody,
        "audit": AuditLog,
    }
    return {
        name: session.scalar(select(func.count()).select_from(model)) or 0
        for name, model in tables.items()
    }


@pytest.mark.integration
def test_integration_report_on_real_postgres(pg_session: Session) -> None:
    """Generate a court-defensible report from a real seeded case and assert every guarantee."""
    ids = _seed(pg_session)

    before = _row_counts(pg_session)

    # Layer-4 outputs (timeline, correlations) are injected — the report never recomputes them.
    timeline_events = (
        TimelineEventItem(
            event_key="e-1",
            utc=datetime(2026, 5, 1, 9, 30, tzinfo=UTC),
            original_tz=None,
            original_local="2026-05-01 05:30",
            tz_assumed=True,
            precision="minute",
            source_module="analysis.ioc",
            event_kind="dns_resolve",
            entity_ids=(ids["domain"],),
            cited_evidence_ids=(ids["ev1"],),
        ),
    )
    timeline_ambiguities = (
        TimelineAmbiguity(
            kind="assumed-tz",
            summary="e-1 had no timezone; UTC was assumed.",
            confidence=0.5,
            event_keys=("e-1",),
            entity_ids=(ids["domain"],),
        ),
    )
    correlations = (
        CorrelationItem(
            source_key=f"entity:{ids['domain']}",
            target_key=f"entity:{ids['ip']}",
            source_entity="evil.example",
            target_entity="203.0.113.9",
            signal_kinds=("shared-evidence",),
            independent_signal_count=1,
            single_signal=True,
            confidence=0.6,
            cited_evidence_ids=(ids["ev1"],),
        ),
    )

    def _generate() -> object:
        return module.generate(
            _IT_CASE,
            _META,
            timeline_events=timeline_events,
            timeline_ambiguities=timeline_ambiguities,
            timeline_summary="1 event.",
            correlations=correlations,
        )

    module = ReportCaseModule.from_session(pg_session)
    artifacts = _generate()

    after = _row_counts(pg_session)

    # READ-ONLY: generating the report changed no row anywhere.
    assert before == after, f"report generation mutated the database: {before} -> {after}"

    report = artifacts.report

    # JSON validates against its own reproducible integrity hash, and is deterministic.
    ok, detail = verify_report(report)
    assert ok, detail
    second = module.generate(_IT_CASE, _META)  # re-render with no Layer-4 inputs still validates
    ok2, _ = verify_report(second.report)
    assert ok2
    # Re-rendering the SAME inputs yields byte-identical JSON (same case -> same hash).
    third = _generate()
    assert render_json(third.report) == render_json(report)
    assert third.integrity_hash == artifacts.integrity_hash

    # PDF is a valid PDF derived from the JSON.
    assert artifacts.pdf_bytes.startswith(b"%PDF-1.7")
    assert artifacts.pdf_bytes.rstrip().endswith(b"%%EOF")
    assert report["integrity"]["hash"].encode() in artifacts.pdf_bytes

    # R2/R3: every evidence item carries a SHA-256 and a verified, ordered custody chain.
    manifest = report["report"]["evidence_manifest"]
    assert len(manifest) == 2
    for item in manifest:
        assert len(item["sha256"]) == 64
        assert item["custody_verified"] is True
        assert [c["sequence"] for c in item["custody_chain"]] == [0, 1]

    # R4: confirmed cites real evidence; confirmed and probabilistic do not bleed.
    confirmed = report["report"]["findings"]["confirmed"]
    probabilistic = report["report"]["findings"]["probabilistic"]
    assert {f["title"] for f in confirmed} == {"Known-bad C2 domain contacted"}
    assert all(f["cited_evidence_ids"] for f in confirmed)
    assert {f["title"] for f in probabilistic} == {"Likely Conti-family sample"}
    assert all("confidence" not in f for f in confirmed)

    # R6: AI suggestions isolated + marked; the promoted one is recorded as human-approved.
    ai = report["report"]["ai_suggestions"]
    assert "UNVERIFIED" in ai["notice"] and "NOT EVIDENCE" in ai["notice"]
    statuses = {s["suggestion_id"]: s for s in ai["items"]}
    assert any(s["promoted"] and s["reviewed_by"] == "lead.investigator" for s in statuses.values())
    assert any(not s["promoted"] and s["status"] == "pending" for s in statuses.values())

    # Timeline ambiguity is shown, not hidden.
    assert any(a["kind"] == "assumed-tz" for a in report["report"]["timeline"]["ambiguities"])

    # R10: audit summary present.
    assert report["report"]["audit_summary"]["count"] == 2

    print(  # noqa: T201 — surfaces the live result under `pytest -rP`
        f"\n[live report] case={_IT_CASE} json_bytes={len(artifacts.json_bytes)} "
        f"pdf_bytes={len(artifacts.pdf_bytes)} integrity={artifacts.integrity_hash[:12]}... "
        f"read_only=OK"
    )
