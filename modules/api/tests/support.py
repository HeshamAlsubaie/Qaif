"""Shared helpers for the API unit tests: canned ORM rows + fake SELECT-only / write sessions.

These prove the API's behaviour WITHOUT a database, exactly as the report module's reader test does
(a fake session that answers ``get``/``scalars`` from canned rows and RAISES on any write). The
real-Postgres proof — row counts unchanged after reads, only the suggestion + audit changed after a
review — lives in ``test_api_integration.py`` (``@pytest.mark.integration``).
"""

from __future__ import annotations

from datetime import UTC, datetime

from starlette.testclient import TestClient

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
from core.evidence.models import ChainOfCustody
from modules.api import create_app
from modules.api.config import ApiConfig
from modules.api.db import read_session_dependency, write_session_dependency

_T0 = datetime(2026, 5, 1, 9, 0, 0, tzinfo=UTC)
CASE_ID = 42


# -- canned rows ------------------------------------------------------------


def build_rows() -> tuple[Case, dict[type, list[object]]]:
    """A single seeded case's ORM rows: evidence + custody, both finding tiers, entities/edges,
    two AI suggestions (pending + accepted), and audit rows. The domain entity carries a BLANK
    original-tz so the timeline surfaces an assumed-tz ambiguity."""
    case = Case(
        id=CASE_ID,
        case_number="CASE-42",
        title="api unit case",
        status="open",
        classification="restricted",
        opened_at=_T0,
        opened_by="analyst.one",
        closed_at=None,
    )
    evidence = Evidence(
        id=1,
        case_id=CASE_ID,
        original_filename="capture.pcap",
        evidence_type="pcap",
        sha256="a" * 64,
        size_bytes=2048,
        storage_uri="s3://bucket/capture.pcap",
        storage_version_id="ver-1",
        acquired_at=_T0,
        acquired_at_original_tz="UTC",
        acquired_by="analyst.one",
        source_description="host-42",
    )
    custody = ChainOfCustody(
        id=1,
        case_id=CASE_ID,
        evidence_id=1,
        action="ACQUIRED",
        actor="analyst.one",
        recorded_at=_T0,
        details=None,
        prev_hash="p" * 64,
        entry_hash="e" * 64,
    )
    domain = Entity(
        id=100,
        case_id=CASE_ID,
        entity_type="Domain",
        value="evil.example",
        normalized_value="evil.example",
        first_seen=_T0,
        first_seen_original_tz="",  # blank ⇒ assumed-tz ambiguity in the timeline
        last_seen=_T0,
        last_seen_original_tz="",
        source_module="analysis.ioc",
        attributes={},
        confidence=None,  # confirmed tier
    )
    ip = Entity(
        id=101,
        case_id=CASE_ID,
        entity_type="IP",
        value="203.0.113.9",
        normalized_value="203.0.113.9",
        first_seen=_T0,
        first_seen_original_tz="UTC",
        last_seen=_T0,
        last_seen_original_tz="UTC",
        source_module="analysis.ioc",
        attributes={},
        confidence=0.6,  # probabilistic tier
    )
    relationship = Relationship(
        id=200,
        case_id=CASE_ID,
        source_entity_id=100,
        target_entity_id=101,
        rel_type="RESOLVES_TO",
        observed_at=_T0,
        observed_at_original_tz="UTC",
        source_module="analysis.ioc",
        evidence_id=1,
        confidence=None,  # confirmed edge
    )
    confirmed = Finding(
        id=10,
        case_id=CASE_ID,
        evidence_id=1,
        module_id="analysis.ioc",
        severity="high",
        title="Known-bad C2 domain contacted",
        description="Host resolved evil.example.",
        observed_at=_T0,
        observed_at_original_tz="UTC",
    )
    probabilistic = ProbabilisticFinding(
        id=20,
        case_id=CASE_ID,
        evidence_id=1,
        module_id="analysis.classifier",
        severity="medium",
        title="Likely Conti-family sample",
        description="Classifier matched family strings.",
        observed_at=_T0,
        observed_at_original_tz="UTC",
        confidence=0.82,
        method_description="string + import hashing",
        limitations="training set is partial",
    )
    pending = AiSuggestion(
        id=300,
        case_id=CASE_ID,
        prompt_hash="c" * 64,
        output_text="Pivot on the shared infrastructure.",
        cited_evidence_ids=[1],
        provider="groq",
        model_name="oss-120b",
        model_version="groq:oss-120b",
        reasoning="Two sources converge.",
        output_type="probabilistic",
        machine_inferred=True,
        created_at=_T0,
        status="pending",
        reviewed_by=None,
        reviewed_at=None,
    )
    accepted = AiSuggestion(
        id=301,
        case_id=CASE_ID,
        prompt_hash="d" * 64,
        output_text="Correlate with case 7.",
        cited_evidence_ids=[1],
        provider="groq",
        model_name="oss-120b",
        model_version="groq:oss-120b",
        reasoning="Reviewer agreed.",
        output_type="probabilistic",
        machine_inferred=True,
        created_at=_T0,
        status="accepted",
        reviewed_by="lead.investigator",
        reviewed_at=_T0,
    )
    audit = AuditLog(
        id=1,
        actor="analyst.one",
        action="case.create",
        target=f"case:{CASE_ID}",
        case_id=CASE_ID,
        occurred_at=_T0,
        occurred_at_original_tz="UTC",
        request_id="req-1",
        ip_address="10.0.0.2",
    )
    rows: dict[type, list[object]] = {
        Evidence: [evidence],
        ChainOfCustody: [custody],
        Entity: [domain, ip],
        Relationship: [relationship],
        Finding: [confirmed],
        ProbabilisticFinding: [probabilistic],
        AiSuggestion: [pending, accepted],
        AuditLog: [audit],
    }
    return case, rows


# -- fake sessions ----------------------------------------------------------


class _FakeScalars:
    def __init__(self, rows: list[object]) -> None:
        self._rows = rows

    def all(self) -> list[object]:
        return list(self._rows)


class ReadOnlyFakeSession:
    """Answers SELECTs (``get``/``scalars``) from canned rows; RAISES on any write."""

    def __init__(self, case: Case | None, rows: dict[type, list[object]]) -> None:
        self._case = case
        self._rows = rows
        self.autoflush = True
        self.writes_attempted = 0

    def get(self, model: type, pk: int) -> object | None:
        if model is Case:
            return self._case if self._case is not None and pk == self._case.id else None
        for row in self._rows.get(model, []):
            if getattr(row, "id", None) == pk:
                return row
        return None

    def scalars(self, statement: object) -> _FakeScalars:
        entity = statement.column_descriptions[0]["entity"]  # type: ignore[attr-defined]
        return _FakeScalars(self._rows.get(entity, []))

    def rollback(self) -> None:  # called by the read-session context manager on exit
        pass

    def close(self) -> None:
        pass

    def _forbidden(self, *args: object, **kwargs: object) -> None:
        self.writes_attempted += 1
        raise AssertionError("read path attempted a write — it must be SELECT-only")

    add = add_all = delete = merge = commit = flush = execute = _forbidden


class WriteFakeSession:
    """A minimal write session for review: get + add + flush + commit, tracking what was added."""

    def __init__(self, rows: dict[type, list[object]]) -> None:
        self._rows = rows
        self.added: list[object] = []
        self.committed = 0
        self.rolled_back = 0

    def get(self, model: type, pk: int) -> object | None:
        for row in self._rows.get(model, []):
            if getattr(row, "id", None) == pk:
                return row
        return None

    def add(self, obj: object) -> None:
        self.added.append(obj)

    def flush(self) -> None:
        pass

    def commit(self) -> None:
        self.committed += 1

    def rollback(self) -> None:
        self.rolled_back += 1

    def close(self) -> None:
        pass


# -- app / client factory ---------------------------------------------------


def make_client(
    *,
    case: Case | None,
    rows: dict[type, list[object]],
    correlation_source: object | None = None,
    config: ApiConfig | None = None,
    write_session: WriteFakeSession | None = None,
    read_session: ReadOnlyFakeSession | None = None,
    role: str | None = "Investigator",
) -> tuple[TestClient, ReadOnlyFakeSession, WriteFakeSession]:
    """Build the app with the read/write session dependencies overridden by fakes.

    ``role`` sets a default ``x-qaif-role`` header on the client so write-route tests act as an
    Investigator by default (reads are ungated, so the header is harmless for them). Pass
    ``role="Viewer"`` to exercise the fail-closed read-only path, or ``role=None`` to send no header
    (which the backend also resolves to Viewer)."""
    reader = read_session or ReadOnlyFakeSession(case, rows)
    writer = write_session or WriteFakeSession(rows)
    app = create_app(
        config=config or ApiConfig(approver_identity="config.approver"),
        read_session_factory=lambda: reader,
        write_session_factory=lambda: writer,
        correlation_source=correlation_source,  # type: ignore[arg-type]
    )
    app.dependency_overrides[read_session_dependency] = lambda: reader
    app.dependency_overrides[write_session_dependency] = lambda: writer
    client = TestClient(app, raise_server_exceptions=False)
    if role is not None:
        client.headers["x-qaif-role"] = role
    return client, reader, writer
