"""Unit tests for the case report generator (``report.case``) — the pure renderer, no database.

Every court-defensibility rule the report must uphold is proven here in memory against a hand-built
:class:`CaseData`: confirmed/probabilistic separation (R4), citation enforcement, unsupported
flagging, AI isolation (R6), timeline-ambiguity honesty, canonical/deterministic JSON with a
reproducible tamper-evident hash, the PDF deriving only from the JSON, and the generator having no
write path (read-only).
"""

from __future__ import annotations

import copy
import json
from datetime import UTC, datetime
from pathlib import Path

import pytest

from modules.report import (
    AiSuggestionItem,
    AuditEntry,
    CaseData,
    CaseInfo,
    CorrelationItem,
    CustodyEntry,
    EntityItem,
    EvidenceItem,
    FindingItem,
    RelationshipItem,
    ReportMeta,
    TimelineAmbiguity,
    TimelineEventItem,
    build_report,
    document_lines,
    render_case_data,
    render_json,
    render_pdf,
    verify_report,
)

_T0 = datetime(2026, 5, 1, 9, 0, 0, tzinfo=UTC)
_META = ReportMeta(
    generated_at=datetime(2026, 6, 1, 12, 0, 0, tzinfo=UTC),
    qaif_version="1.2.3",
    qaif_commit="abcdef0",
)


def _case_info() -> CaseInfo:
    return CaseInfo(
        case_id=7,
        case_number="CASE-2026-007",
        title="Ransomware intrusion at host-42",
        status="open",
        classification="restricted",
        opened_at=_T0,
        opened_by="analyst.one",
        closed_at=None,
    )


def _evidence(evidence_id: int, sha: str, *, chain_len: int = 2) -> EvidenceItem:
    chain = tuple(
        CustodyEntry(
            sequence=i,
            action="ACQUIRED" if i == 0 else "ANALYZED",
            actor="analyst.one",
            recorded_at=_T0,
            details=None,
            prev_hash="p" * 64,
            entry_hash=f"{evidence_id:02d}{i:02d}" + "e" * 60,
        )
        for i in range(chain_len)
    )
    return EvidenceItem(
        evidence_id=evidence_id,
        original_filename=f"artifact-{evidence_id}.bin",
        evidence_type="pcap",
        sha256=sha,
        size_bytes=1024,
        source="host-42 acquisition",
        acquired_at=_T0,
        acquired_at_original_tz="UTC",
        acquired_by="analyst.one",
        storage_version_id="v1",
        custody_chain=chain,
        custody_verified=True,
        custody_error=None,
    )


def _rich_case() -> CaseData:
    """A case exercising every section and both the supported and unsupported paths."""
    ev1 = _evidence(1, "a" * 64)
    ev2 = _evidence(2, "b" * 64)
    return CaseData(
        case=_case_info(),
        evidence=(ev1, ev2),
        confirmed_findings=(
            FindingItem(
                finding_id=10,
                module_id="analysis.ioc",
                severity="high",
                title="Known-bad C2 domain contacted",
                description="Host resolved evil.example and beaconed.",
                observed_at=_T0,
                observed_at_original_tz="UTC",
                cited_evidence_ids=(1,),
            ),
            # A confirmed finding whose only citation is not in the manifest — a REPORT ERROR.
            FindingItem(
                finding_id=11,
                module_id="analysis.ioc",
                severity="medium",
                title="Uncited confirmed claim",
                description="Should never appear as confirmed.",
                observed_at=_T0,
                observed_at_original_tz="UTC",
                cited_evidence_ids=(999,),
            ),
        ),
        probabilistic_findings=(
            FindingItem(
                finding_id=20,
                module_id="analysis.classifier",
                severity="medium",
                title="Likely Conti-family sample",
                description="Classifier match on strings.",
                observed_at=_T0,
                observed_at_original_tz="UTC",
                cited_evidence_ids=(2,),
                confidence=0.82,
                method_description="string + import hashing",
                limitations="training set is partial",
            ),
            # Probabilistic finding with no traceable evidence — shown but marked unsupported.
            FindingItem(
                finding_id=21,
                module_id="analysis.classifier",
                severity="low",
                title="Speculative family guess",
                description="No evidence backs this.",
                observed_at=_T0,
                observed_at_original_tz="UTC",
                cited_evidence_ids=(999,),
                confidence=0.3,
                method_description="weak heuristic",
                limitations="insufficient signal",
            ),
        ),
        entities=(
            EntityItem(
                entity_id=100,
                entity_type="Domain",
                value="evil.example",
                normalized_value="evil.example",
                tier="confirmed",
                cited_evidence_ids=(1,),
            ),
            # Orphan entity — no edge grounds it; must surface as unsupported.
            EntityItem(
                entity_id=101,
                entity_type="IP",
                value="203.0.113.9",
                normalized_value="203.0.113.9",
                tier="probabilistic",
                cited_evidence_ids=(),
            ),
        ),
        relationships=(
            RelationshipItem(
                relationship_id=200,
                rel_type="CONTACTED",
                source_entity_id=100,
                target_entity_id=101,
                tier="confirmed",
                evidence_id=1,
                confidence=None,
            ),
            # Edge whose cited evidence is not in the manifest — unsupported.
            RelationshipItem(
                relationship_id=201,
                rel_type="RESOLVES_TO",
                source_entity_id=100,
                target_entity_id=101,
                tier="probabilistic",
                evidence_id=999,
                confidence=0.4,
            ),
        ),
        timeline_events=(
            TimelineEventItem(
                event_key="e-1",
                utc=_T0,
                original_tz="UTC",
                original_local="2026-05-01T09:00:00",
                tz_assumed=False,
                precision="second",
                source_module="analysis.ioc",
                event_kind="c2_contact",
                entity_ids=(100,),
                cited_evidence_ids=(1,),
            ),
            TimelineEventItem(
                event_key="e-2",
                utc=_T0,
                original_tz=None,
                original_local="2026-05-01 05:00",
                tz_assumed=True,
                precision="minute",
                source_module="ingestion.network",
                event_kind="login",
                entity_ids=(101,),
                cited_evidence_ids=(2,),
            ),
        ),
        timeline_ambiguities=(
            TimelineAmbiguity(
                kind="assumed-tz",
                summary="e-2 had no timezone; UTC was assumed.",
                confidence=0.5,
                event_keys=("e-2",),
                entity_ids=(101,),
            ),
            TimelineAmbiguity(
                kind="indeterminate-order",
                summary="e-1 and e-2 share an instant; order is not determinable.",
                confidence=0.5,
                event_keys=("e-1", "e-2"),
                entity_ids=(100, 101),
            ),
        ),
        timeline_summary="2 events across 2 modules.",
        correlations=(
            CorrelationItem(
                source_key="entity:100",
                target_key="entity:101",
                source_entity="evil.example",
                target_entity="203.0.113.9",
                signal_kinds=("shared-evidence", "co-occurrence"),
                independent_signal_count=2,
                single_signal=False,
                confidence=0.71,
                cited_evidence_ids=(1, 2),
            ),
        ),
        ai_suggestions=(
            AiSuggestionItem(
                suggestion_id=300,
                provider="groq",
                model_name="oss-120b",
                output_text="Consider pivoting on the shared wallet.",
                reasoning="Two sources converge.",
                output_type="probabilistic",
                machine_inferred=True,
                status="pending",
                reviewed_by=None,
                reviewed_at=None,
                cited_evidence_ids=(1,),
            ),
            AiSuggestionItem(
                suggestion_id=301,
                provider="groq",
                model_name="oss-120b",
                output_text="Promoted lead approved by a human.",
                reasoning="Reviewer agreed.",
                output_type="probabilistic",
                machine_inferred=True,
                status="accepted",
                reviewed_by="lead.investigator",
                reviewed_at=_T0,
                cited_evidence_ids=(2,),
            ),
        ),
        audit=(
            AuditEntry(
                action="case.create",
                actor="analyst.one",
                target="case:7",
                occurred_at=_T0,
                occurred_at_original_tz="UTC",
                request_id="req-1",
                ip_address="10.0.0.2",
            ),
            AuditEntry(
                action="evidence.ingest",
                actor="analyst.one",
                target="evidence:1",
                occurred_at=_T0,
                occurred_at_original_tz="UTC",
                request_id="req-2",
                ip_address="10.0.0.2",
            ),
        ),
    )


@pytest.fixture
def rich_report() -> dict[str, object]:
    return build_report(_rich_case(), _META)


# --- R4: confirmed vs probabilistic --------------------------------------------------------------


def test_confirmed_finding_without_citation_is_a_report_error_not_confirmed(rich_report) -> None:
    confirmed = rich_report["report"]["findings"]["confirmed"]
    ids = {f["finding_id"] for f in confirmed}
    assert 10 in ids  # cited a real evidence item -> allowed
    assert 11 not in ids  # uncited -> excluded from confirmed
    errors = rich_report["report"]["report_errors"]
    assert any(
        e["kind"] == "confirmed_finding_without_citation" and e["finding_id"] == 11 for e in errors
    )


def test_confirmed_and_probabilistic_do_not_bleed(rich_report) -> None:
    confirmed = rich_report["report"]["findings"]["confirmed"]
    probabilistic = rich_report["report"]["findings"]["probabilistic"]
    assert all(f["tier"] == "confirmed" for f in confirmed)
    assert all(f["tier"] == "probabilistic" for f in probabilistic)
    # Physically separate: no id in common, and only probabilistic carries a confidence.
    assert {f["finding_id"] for f in confirmed}.isdisjoint({f["finding_id"] for f in probabilistic})
    assert all("confidence" not in f for f in confirmed)
    assert all("confidence" in f for f in probabilistic)


def test_every_confirmed_finding_cites_at_least_one_real_evidence(rich_report) -> None:
    manifest_ids = {e["evidence_id"] for e in rich_report["report"]["evidence_manifest"]}
    for finding in rich_report["report"]["findings"]["confirmed"]:
        assert finding["cited_evidence_ids"]
        assert set(finding["cited_evidence_ids"]) <= manifest_ids


# --- R2/R3: evidence manifest -------------------------------------------------------------------


def test_every_evidence_item_has_sha256_and_ordered_custody_chain(rich_report) -> None:
    manifest = rich_report["report"]["evidence_manifest"]
    assert manifest
    for item in manifest:
        assert len(item["sha256"]) == 64
        sequences = [c["sequence"] for c in item["custody_chain"]]
        assert sequences == sorted(sequences)  # append-only order preserved
        assert item["custody_verified"] is True
        for entry in item["custody_chain"]:
            assert entry["entry_hash"] and entry["prev_hash"]


# --- every claim cites evidence / unsupported flagging ------------------------------------------


def test_orphan_entity_flagged_unsupported(rich_report) -> None:
    entities = {e["entity_id"]: e for e in rich_report["report"]["entities"]}
    assert entities[100]["supported"] is True
    assert entities[101]["supported"] is False
    assert any(
        u["kind"] == "entity" and u["ref"] == 101 for u in rich_report["report"]["unsupported"]
    )


def test_relationship_with_missing_evidence_flagged_unsupported(rich_report) -> None:
    rels = {r["relationship_id"]: r for r in rich_report["report"]["relationships"]}
    assert rels[200]["supported"] is True and rels[200]["cited_evidence_ids"] == [1]
    assert rels[201]["supported"] is False and rels[201]["cited_evidence_ids"] == []
    assert any(
        u["kind"] == "relationship" and u["ref"] == 201
        for u in rich_report["report"]["unsupported"]
    )


def test_probabilistic_finding_without_evidence_marked_unsupported(rich_report) -> None:
    prob = {f["finding_id"]: f for f in rich_report["report"]["findings"]["probabilistic"]}
    assert prob[20]["supported"] is True
    assert prob[21]["supported"] is False
    assert any(
        u["kind"] == "probabilistic_finding" and u["ref"] == 21
        for u in rich_report["report"]["unsupported"]
    )


# --- timeline (R8 ambiguities shown) ------------------------------------------------------------


def test_timeline_ambiguities_are_shown_not_hidden(rich_report) -> None:
    ambiguities = rich_report["report"]["timeline"]["ambiguities"]
    kinds = {a["kind"] for a in ambiguities}
    assert {"assumed-tz", "indeterminate-order"} <= kinds
    events = rich_report["report"]["timeline"]["events"]
    assert any(e["tz_assumed"] for e in events)  # the assumed-tz event is not silently normalized


# --- correlations (probabilistic, machine-inferred) ---------------------------------------------


def test_correlations_are_machine_inferred_and_await_review(rich_report) -> None:
    items = rich_report["report"]["correlations"]["items"]
    assert items
    for item in items:
        assert item["machine_inferred"] is True
        assert item["awaits_human_review"] is True
    assert "MACHINE-INFERRED" in rich_report["report"]["correlations"]["notice"]


# --- R6: AI suggestions isolated and marked -----------------------------------------------------


def test_ai_suggestions_isolated_and_marked_unverified(rich_report) -> None:
    ai = rich_report["report"]["ai_suggestions"]
    assert "UNVERIFIED" in ai["notice"] and "NOT EVIDENCE" in ai["notice"]
    # AI output text never appears in either findings section (never mixed).
    finding_titles = {f["title"] for f in rich_report["report"]["findings"]["confirmed"]} | {
        f["title"] for f in rich_report["report"]["findings"]["probabilistic"]
    }
    for suggestion in ai["items"]:
        assert suggestion["output_text"] not in finding_titles


def test_ai_promotion_recorded(rich_report) -> None:
    ai = {s["suggestion_id"]: s for s in rich_report["report"]["ai_suggestions"]["items"]}
    assert ai[300]["promoted"] is False and ai[300]["status"] == "pending"
    assert ai[301]["promoted"] is True and ai[301]["reviewed_by"] == "lead.investigator"


# --- R10: audit summary -------------------------------------------------------------------------


def test_audit_summary_present(rich_report) -> None:
    audit = rich_report["report"]["audit_summary"]
    assert audit["count"] == 2
    assert {a["action"] for a in audit["actions"]} == {"case.create", "evidence.ingest"}


# --- integrity: canonical + deterministic + tamper-evident --------------------------------------


def test_json_is_canonical_and_deterministic(rich_report) -> None:
    first = render_json(rich_report)
    second = render_json(build_report(_rich_case(), _META))
    assert first == second  # same case + meta -> identical bytes
    # Canonical: re-serializing the parsed doc with sorted compact keys yields the same bytes.
    parsed = json.loads(first)
    recanonical = json.dumps(parsed, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    assert recanonical.encode("utf-8") == first


def test_same_case_same_integrity_hash() -> None:
    a = render_case_data(_rich_case(), _META)
    b = render_case_data(_rich_case(), _META)
    assert a.integrity_hash == b.integrity_hash
    assert a.json_bytes == b.json_bytes
    assert a.pdf_bytes == b.pdf_bytes  # the PDF is deterministic too


def test_integrity_hash_verifies_and_detects_tampering(rich_report) -> None:
    ok, _ = verify_report(rich_report)
    assert ok
    tampered = copy.deepcopy(rich_report)
    tampered["report"]["case"]["title"] = "ALTERED"
    ok2, detail = verify_report(tampered)
    assert ok2 is False and "mismatch" in detail


def test_integrity_hash_excludes_itself(rich_report) -> None:
    # The hash is over the body WITHOUT the integrity object; recomputing over that body matches.
    from modules.report.canonical import compute_integrity_hash

    body = {k: v for k, v in rich_report.items() if k != "integrity"}
    assert compute_integrity_hash(body) == rich_report["integrity"]["hash"]


def test_report_without_integrity_hash_fails_verification() -> None:
    assert verify_report({"report": {}}) == (False, "report carries no integrity hash")


# --- PDF derives only from the JSON -------------------------------------------------------------


def test_pdf_is_a_valid_pdf(rich_report) -> None:
    pdf = render_pdf(rich_report)
    assert pdf.startswith(b"%PDF-1.7")
    assert pdf.rstrip().endswith(b"%%EOF")


def test_pdf_contains_facts_that_are_in_the_json(rich_report) -> None:
    pdf = render_pdf(rich_report)
    assert rich_report["integrity"]["hash"].encode() in pdf
    assert b"CASE-2026-007" in pdf
    assert (b"a" * 64) in pdf  # evidence 1 SHA-256, printed on its own (unwrapped) line
    assert b"Known-bad C2 domain contacted" in pdf


def test_pdf_contains_no_fact_absent_from_the_json(rich_report) -> None:
    # A sentinel string that appears nowhere in the JSON must appear nowhere in the PDF.
    sentinel = "ZZZ-NOT-IN-ANY-FIELD-9x9x9"
    assert sentinel not in render_json(rich_report).decode()
    assert sentinel.encode() not in render_pdf(rich_report)


def test_pdf_tracks_the_json_removing_evidence_removes_it_from_pdf(rich_report) -> None:
    # Drop evidence 1 from the report body; its SHA-256 must vanish from the derived PDF —
    # proving there is no independent data path feeding the PDF.
    reduced = copy.deepcopy(rich_report)
    reduced["report"]["evidence_manifest"] = [
        e for e in reduced["report"]["evidence_manifest"] if e["evidence_id"] != 1
    ]
    assert (b"a" * 64) in render_pdf(rich_report)
    assert (b"a" * 64) not in render_pdf(reduced)


def test_pdf_document_lines_are_a_pure_function_of_the_report(rich_report) -> None:
    # document_lines takes only the report dict; a deep copy yields identical lines.
    assert document_lines(rich_report) == document_lines(copy.deepcopy(rich_report))


# --- empty case robustness ----------------------------------------------------------------------


def test_empty_case_renders_without_error() -> None:
    data = CaseData(case=_case_info())
    artifacts = render_case_data(data, _META)
    assert artifacts.report["report"]["findings"]["confirmed"] == []
    assert artifacts.report["report"]["evidence_manifest"] == []
    ok, _ = verify_report(artifacts.report)
    assert ok
    assert render_pdf(artifacts.report).startswith(b"%PDF")


# --- read-only: the generator has no write path -------------------------------------------------


def test_generator_source_has_no_database_write_path() -> None:
    """The report reader/module issue SELECT only — no add/insert/update/delete/commit anywhere.

    A source-level guarantee: if a future edit introduces a write, this fails. (The integration test
    additionally proves at runtime, on real Postgres, that row counts are unchanged after a report.)
    """
    report_pkg = Path(__file__).resolve().parents[1] / "modules" / "report"
    # Scoped to Session mutations (``session.add`` also matches ``self._session.add``) so a set's
    # ``.add`` is not a false positive, plus raw DML — the reader must be SELECT-only.
    forbidden = (
        "session.add(",
        "session.add_all(",
        "session.delete(",
        "session.merge(",
        "session.commit(",
        "session.flush(",
        "session.bulk_save",
        "session.execute(",
        "INSERT INTO",
        "UPDATE ",
        "DELETE FROM",
    )
    for source in report_pkg.glob("*.py"):
        text = source.read_text(encoding="utf-8")
        for token in forbidden:
            assert token not in text, f"{source.name} contains a write path: {token!r}"


# --- reader: assemble CaseData from a session (SELECT-only), no real database -------------------


class _FakeScalars:
    """Stands in for a SQLAlchemy ScalarResult — only ``.all()`` is used by the reader."""

    def __init__(self, rows: list[object]) -> None:
        self._rows = rows

    def all(self) -> list[object]:
        return list(self._rows)


class _ReadOnlyFakeSession:
    """A session that answers SELECTs from canned rows and RAISES on any write.

    It proves, without a database, that :class:`CaseReader` reads via ``get``/``scalars`` only —
    any ``add``/``delete``/``commit``/``flush``/``execute`` would blow up the test.
    """

    def __init__(self, case: object, rows_by_model: dict[type, list[object]]) -> None:
        self._case = case
        self._rows = rows_by_model

    def get(self, model: type, pk: int) -> object | None:
        return self._case if pk == getattr(self._case, "id", None) else None

    def scalars(self, statement: object) -> _FakeScalars:
        entity = statement.column_descriptions[0]["entity"]  # type: ignore[attr-defined]
        return _FakeScalars(self._rows.get(entity, []))

    def _forbidden(self, *args: object, **kwargs: object) -> None:
        raise AssertionError("reader attempted a write — it must be SELECT-only")

    add = add_all = delete = merge = commit = flush = execute = _forbidden


def test_reader_assembles_case_data_via_select_only() -> None:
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
    from modules.report import CaseReader, ReportCaseModule, default_meta

    case = Case(
        id=5,
        case_number="CASE-5",
        title="reader test",
        status="open",
        classification="restricted",
        opened_at=_T0,
        opened_by="analyst.one",
    )
    evidence = Evidence(
        id=1,
        case_id=5,
        original_filename="c.pcap",
        evidence_type="pcap",
        sha256="a" * 64,
        size_bytes=10,
        acquired_at=_T0,
        acquired_at_original_tz="UTC",
        acquired_by="analyst.one",
        source_description="host",
        storage_version_id="v1",
    )
    custody = ChainOfCustody(
        id=1,
        case_id=5,
        evidence_id=1,
        action="ACQUIRED",
        actor="analyst.one",
        recorded_at=_T0,
        details=None,
        prev_hash="p" * 64,
        entry_hash="e" * 64,
    )
    confirmed = Finding(
        id=10,
        case_id=5,
        evidence_id=1,
        module_id="analysis.ioc",
        severity="high",
        title="C2 contact",
        description="desc",
        observed_at=_T0,
        observed_at_original_tz="UTC",
    )
    probabilistic = ProbabilisticFinding(
        id=20,
        case_id=5,
        evidence_id=1,
        module_id="analysis.classifier",
        severity="medium",
        title="likely family",
        description="desc",
        observed_at=_T0,
        observed_at_original_tz="UTC",
        confidence=0.8,
        method_description="method",
        limitations="limits",
    )
    grounded = Entity(
        id=100,
        case_id=5,
        entity_type="Domain",
        value="evil.example",
        normalized_value="evil.example",
        first_seen=_T0,
        first_seen_original_tz="UTC",
        last_seen=_T0,
        last_seen_original_tz="UTC",
        source_module="analysis.ioc",
        attributes={},
        confidence=None,
    )
    orphan = Entity(
        id=101,
        case_id=5,
        entity_type="IP",
        value="203.0.113.9",
        normalized_value="203.0.113.9",
        first_seen=_T0,
        first_seen_original_tz="UTC",
        last_seen=_T0,
        last_seen_original_tz="UTC",
        source_module="analysis.ioc",
        attributes={},
        confidence=0.5,
    )
    relationship = Relationship(
        id=200,
        case_id=5,
        source_entity_id=100,
        target_entity_id=100,
        rel_type="RESOLVES_TO",
        observed_at=_T0,
        observed_at_original_tz="UTC",
        source_module="analysis.ioc",
        evidence_id=1,
        confidence=None,
    )
    suggestion = AiSuggestion(
        id=300,
        case_id=5,
        prompt_hash="c" * 64,
        output_text="pivot",
        cited_evidence_ids=[1],
        provider="groq",
        model_name="oss-120b",
        model_version="2026-05",
        reasoning="because",
        output_type="probabilistic",
        machine_inferred=True,
        created_at=_T0,
        status="pending",
        reviewed_by=None,
        reviewed_at=None,
    )
    audit = AuditLog(
        id=1,
        actor="analyst.one",
        action="case.create",
        target="case:5",
        case_id=5,
        occurred_at=_T0,
        occurred_at_original_tz="UTC",
        request_id="req-1",
        ip_address="10.0.0.2",
    )
    session = _ReadOnlyFakeSession(
        case,
        {
            Evidence: [evidence],
            ChainOfCustody: [custody],
            Finding: [confirmed],
            ProbabilisticFinding: [probabilistic],
            Entity: [grounded, orphan],
            Relationship: [relationship],
            AiSuggestion: [suggestion],
            AuditLog: [audit],
        },
    )

    data = CaseReader(session).read_case(5)  # type: ignore[arg-type]
    assert data.case.case_number == "CASE-5"
    assert len(data.evidence) == 1
    # The canned custody rows do not hash-verify — the reader records that, never hides it.
    assert data.evidence[0].custody_verified is False
    assert data.evidence[0].custody_error is not None
    # Entity grounding is derived from edges: 100 participates in an edge, 101 is an orphan.
    grounding = {e.entity_id: e.cited_evidence_ids for e in data.entities}
    assert grounding[100] == (1,)
    assert grounding[101] == ()
    # Confirmed vs probabilistic came from their SEPARATE tables.
    assert [f.finding_id for f in data.confirmed_findings] == [10]
    assert [f.finding_id for f in data.probabilistic_findings] == [20]

    # And it renders end-to-end through the module (module.generate + render path).
    artifacts = ReportCaseModule.from_session(session).generate(5, _META)  # type: ignore[arg-type]
    ok, _ = verify_report(artifacts.report)
    assert ok

    # A missing case is a hard error, never a silent empty report.
    from modules.report.errors import CaseNotFoundError

    with pytest.raises(CaseNotFoundError):
        CaseReader(session).read_case(999)  # type: ignore[arg-type]

    # default_meta reads version/commit from the environment (R7: env only).
    meta = default_meta(_T0)
    assert meta.module_id == "report.case"
    assert meta.qaif_version  # "unknown" or an env value, never empty
