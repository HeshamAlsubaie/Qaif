"""Tests for the timeline reconciliation (modules.correlation.timeline).

The reconciler is pure, so these run in memory: synthetic event sets are ordered on UTC and every
timing ambiguity is asserted to be SURFACED as an explicit finding, never silently resolved. Each
claim the task makes has a test:

* events order on UTC when unambiguous;
* an event with no recorded original tz -> "assumed tz" finding, still placed, original recorded
  as missing (R8);
* two day-precision events on the same day -> "relative order indeterminate", no invented order;
* two cross-source events within the skew threshold -> "within skew window";
* identical UTC from two sources -> co-occurring, not sequenced;
* every event preserves BOTH utc and original (R8) — the original is never dropped;
* events reference entities by Postgres id and are joinable to the 4.1 graph nodes;
* uncertain orderings are probabilistic and the summary is confirmed (R4 separation).

Integration tests (``@pytest.mark.integration``) reconcile a real seeded multi-source event set
in Postgres; co-located under the module, deselected by default.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest

from modules.correlation.timeline import (
    AMBIGUITY_ASSUMED_TZ,
    AMBIGUITY_CLOCK_SKEW,
    AMBIGUITY_PRECISION_OVERLAP,
    AMBIGUITY_TIE,
    DAY,
    FINDING_SUMMARY,
    SECOND,
    CorrelationTimelineModule,
    StaticTimelineSource,
    TimelineConfig,
    TimelineEvent,
    TimelineFinding,
    classify_tz,
    make_event,
    reconcile,
    reconstruct_local,
)

_CASE = 42
_CONFIG = TimelineConfig(skew_threshold_seconds=2.0)


def _t(hour: int, minute: int = 0, second: int = 0, *, day: int = 1) -> datetime:
    return datetime(2026, 1, day, hour, minute, second, tzinfo=UTC)


def _event(
    row_id: int,
    utc: datetime,
    *,
    source: str = "analysis.crypto",
    kind: str = "relationship",
    precision: str = SECOND,
    tz: str | None = "UTC",
    entity_ids: tuple[int, ...] = (),
    case_id: int = _CASE,
) -> TimelineEvent:
    """Build an event directly via the R8-complete constructor (config-driven tz/precision)."""
    config = TimelineConfig(source_precision={source: precision})
    return make_event(
        case_id=case_id,
        utc=utc,
        raw_original_tz=tz,
        source_module=source,
        event_kind=kind,
        source_row_id=row_id,
        entity_ids=entity_ids,
        attributes={"precision": precision},
        config=config,
    )


def _reconcile(*events: TimelineEvent, config: TimelineConfig = _CONFIG):
    return reconcile(_CASE, tuple(events), config)


# === ordering on UTC when unambiguous ======================================


def test_events_order_on_utc_when_unambiguous() -> None:
    a = _event(1, _t(9), source="analysis.crypto", precision=SECOND)
    b = _event(2, _t(10), source="ingestion.network", precision=SECOND)
    c = _event(3, _t(11), source="analysis.classifier", precision=SECOND)
    result = _reconcile(c, a, b)  # deliberately unsorted input
    assert [e.source_row_id for e in result.events] == [1, 2, 3]
    # No ambiguity: no probabilistic findings at all — only the confirmed summary.
    assert result.probabilistic_findings == ()
    assert len(result.confirmed_findings) == 1


def test_empty_case_yields_a_confirmed_no_events_summary() -> None:
    result = reconcile(_CASE, (), _CONFIG)
    assert result.events == ()
    summary = result.findings_of_kind(FINDING_SUMMARY)[0]
    assert summary.output_type == "confirmed" and "no events" in summary.summary
    assert result.probabilistic_findings == ()


def test_unambiguous_ordering_is_confirmed_not_probabilistic() -> None:
    # R4: a definite ordering is confirmed; the summary is the confirmed fact.
    result = _reconcile(_event(1, _t(9)), _event(2, _t(10, second=30)))
    summary = result.findings_of_kind(FINDING_SUMMARY)[0]
    assert summary.output_type == "confirmed" and summary.confidence is None
    assert result.probabilistic_findings == ()


# === ambiguity #1: assumed / unrecorded timezone ===========================


def test_unrecorded_tz_is_assumed_finding_event_still_placed_and_marked() -> None:
    known = _event(1, _t(9), source="analysis.crypto", tz="Europe/Moscow")
    unknown = _event(2, _t(12), source="ingestion.network", tz="unknown")
    result = _reconcile(known, unknown)
    # The event is STILL placed in the timeline (not dropped).
    assert [e.source_row_id for e in result.events] == [1, 2]
    # ...and flagged as an assumption, with the original recorded as MISSING, not invented (R8).
    placed = next(e for e in result.events if e.source_row_id == 2)
    assert placed.tz_assumed is True
    assert placed.original_tz is None  # the missing original is recorded as missing
    assert placed.assumed_tz == "UTC"
    assumed_findings = result.findings_of_kind(AMBIGUITY_ASSUMED_TZ)
    assert len(assumed_findings) == 1
    assert "assumed tz (UTC)" in assumed_findings[0].summary
    assert "not recorded at source" in assumed_findings[0].summary
    assert assumed_findings[0].output_type == "probabilistic"


def test_recorded_tz_is_not_flagged_assumed() -> None:
    result = _reconcile(_event(1, _t(9), tz="Europe/Moscow"), _event(2, _t(10), tz="+05:30"))
    assert result.findings_of_kind(AMBIGUITY_ASSUMED_TZ) == ()
    assert all(e.tz_assumed is False for e in result.events)


def test_classify_tz_markers_and_blank() -> None:
    for marker in ("unknown", "", "  ", "?", "N/A", None):
        original, assumed, assumed_tz = classify_tz(marker, _CONFIG)
        assert original is None and assumed is True and assumed_tz == "UTC"
    original, assumed, _ = classify_tz("Europe/Berlin", _CONFIG)
    assert original == "Europe/Berlin" and assumed is False


# === ambiguity #2: coarse precision overlap ================================


def test_two_day_precision_events_same_day_are_indeterminate_not_ordered() -> None:
    # Both day-precision, stored at midnight of the same day -> windows fully overlap.
    a = _event(1, _t(0, day=5), source="ingestion.darkweb", precision=DAY, entity_ids=(11,))
    b = _event(2, _t(0, day=5), source="analysis.classifier", precision=DAY, entity_ids=(22,))
    result = _reconcile(a, b)
    overlap = result.findings_of_kind(AMBIGUITY_PRECISION_OVERLAP)
    assert len(overlap) == 1, "same-day day-precision events must be flagged indeterminate"
    assert "relative order indeterminate" in overlap[0].summary
    # NO false ordering asserted: it is NOT a tie (co-occurrence), it is a precision overlap.
    assert result.findings_of_kind(AMBIGUITY_TIE) == ()
    # The finding carries both events and both entity ids.
    assert set(overlap[0].entity_ids) == {11, 22}


def test_day_precision_contains_a_second_event_is_indeterminate() -> None:
    # A whole-day event and a precise event inside that day cannot be ordered.
    day_event = _event(1, _t(0, day=6), source="ingestion.darkweb", precision=DAY)
    second_event = _event(2, _t(15, 30, day=6), source="analysis.crypto", precision=SECOND)
    result = _reconcile(day_event, second_event)
    assert len(result.findings_of_kind(AMBIGUITY_PRECISION_OVERLAP)) == 1


def test_day_precision_events_on_different_days_are_orderable() -> None:
    a = _event(1, _t(0, day=5), source="ingestion.darkweb", precision=DAY)
    b = _event(2, _t(0, day=6), source="ingestion.darkweb", precision=DAY)
    result = _reconcile(a, b)
    assert result.probabilistic_findings == ()  # different days -> definite order


# === ambiguity #3: clock skew ==============================================


def test_cross_source_events_within_skew_window_are_flagged() -> None:
    a = _event(1, _t(10, 0, 0), source="ingestion.network", precision=SECOND)
    b = _event(
        2, _t(10, 0, 1), source="analysis.crypto", precision=SECOND
    )  # 1s later, other source
    result = _reconcile(a, b, config=TimelineConfig(skew_threshold_seconds=2.0))
    skew = result.findings_of_kind(AMBIGUITY_CLOCK_SKEW)
    assert len(skew) == 1
    assert "within skew window" in skew[0].summary.lower()
    assert skew[0].output_type == "probabilistic"


def test_same_source_within_skew_is_not_flagged() -> None:
    # One source's own clock is internally consistent: a small gap is real ordering, not skew.
    a = _event(1, _t(10, 0, 0), source="ingestion.network", precision=SECOND)
    b = _event(2, _t(10, 0, 1), source="ingestion.network", precision=SECOND)
    result = _reconcile(a, b, config=TimelineConfig(skew_threshold_seconds=2.0))
    assert result.findings_of_kind(AMBIGUITY_CLOCK_SKEW) == ()
    assert result.probabilistic_findings == ()


def test_cross_source_gap_beyond_threshold_is_orderable() -> None:
    a = _event(1, _t(10, 0, 0), source="ingestion.network", precision=SECOND)
    b = _event(2, _t(10, 0, 30), source="analysis.crypto", precision=SECOND)  # 30s > 2s
    result = _reconcile(a, b, config=TimelineConfig(skew_threshold_seconds=2.0))
    assert result.probabilistic_findings == ()


# === ambiguity #4: ties (co-occurrence) ====================================


def test_identical_utc_from_two_sources_is_co_occurring_not_sequenced() -> None:
    a = _event(1, _t(10, 0, 0), source="ingestion.network", precision=SECOND, entity_ids=(7,))
    b = _event(2, _t(10, 0, 0), source="analysis.crypto", precision=SECOND, entity_ids=(8,))
    result = _reconcile(a, b)
    tie = result.findings_of_kind(AMBIGUITY_TIE)
    assert len(tie) == 1
    assert "co-occurring" in tie[0].summary.lower()
    assert "not a definite sequence" in tie[0].summary.lower()
    # It is a tie, not a precision-overlap or skew.
    assert result.findings_of_kind(AMBIGUITY_PRECISION_OVERLAP) == ()
    assert result.findings_of_kind(AMBIGUITY_CLOCK_SKEW) == ()


# === R8: both utc and original preserved on every event ====================


def test_every_event_preserves_utc_and_original_r8() -> None:
    events = [
        _event(1, _t(9), tz="Europe/Moscow"),
        _event(2, _t(10), tz="+05:30"),
        _event(3, _t(11), tz="unknown"),  # original missing -> recorded as missing, not dropped
        _event(4, _t(12), tz="UTC"),
    ]
    result = _reconcile(*events)
    for event in result.events:
        assert event.utc.tzinfo is not None  # UTC always present
        assert event.original_local  # the reconstructed local is always present
        if event.tz_assumed:
            # The missing original is explicitly recorded as missing (None) + the assumed zone.
            assert event.original_tz is None and event.assumed_tz is not None
        else:
            # The recorded original zone is kept verbatim, never discarded.
            assert event.original_tz is not None


def test_original_local_reconstructs_the_source_wall_clock() -> None:
    # 10:00 UTC in Moscow (+03:00) is 13:00 local — R8 keeps the original wall-clock reachable.
    assert reconstruct_local(_t(10), "Europe/Moscow") == "2026-01-01T13:00:00+03:00"
    assert reconstruct_local(_t(10), "+05:30") == "2026-01-01T15:30:00+05:30"
    assert reconstruct_local(_t(10), "UTC") == "2026-01-01T10:00:00+00:00"
    # Unresolvable / missing zone falls back to UTC honestly (never invents a local).
    assert reconstruct_local(_t(10), None) == "2026-01-01T10:00:00+00:00"
    assert reconstruct_local(_t(10), "Mars/Olympus") == "2026-01-01T10:00:00+00:00"


# === Postgres-id entity linkage (joinable to 4.1 graph nodes) ==============


def test_events_reference_entities_by_postgres_id() -> None:
    rel = _event(1, _t(9), source="analysis.crypto", kind="relationship", entity_ids=(5, 6))
    ent = _event(2, _t(10), source="analysis.crypto", kind="entity.first_seen", entity_ids=(5,))
    result = _reconcile(rel, ent)
    # Every event carries its entity ids by Postgres id — the SAME ids 4.1 puts on graph nodes.
    by_id = {e.source_row_id: e for e in result.events}
    assert by_id[1].entity_ids == (5, 6) and by_id[1].has_linked_entity
    assert by_id[2].entity_ids == (5,)
    # Entity 5 appears in both a timeline event and (via id) a graph node -> joinable.
    involved = {eid for e in result.events for eid in e.entity_ids}
    assert 5 in involved and 6 in involved


def test_event_with_no_entity_is_allowed_and_recorded_not_silent() -> None:
    activity = _event(
        1, _t(9), source="evidence.acquisition", kind="evidence.acquired", entity_ids=()
    )
    result = _reconcile(activity)
    event = result.events[0]
    assert event.entity_ids == () and event.has_linked_entity is False


# === summary finding (confirmed facts) =====================================


def test_summary_counts_events_assumed_tz_and_indeterminate_pairs() -> None:
    events = [
        _event(1, _t(0, day=5), source="ingestion.darkweb", precision=DAY, entity_ids=(1,)),
        _event(
            2, _t(0, day=5), source="analysis.classifier", precision=DAY, entity_ids=(2,)
        ),  # overlap
        _event(3, _t(20), source="ingestion.network", tz="unknown", entity_ids=(3,)),  # assumed tz
    ]
    result = _reconcile(*events)
    summary = result.findings_of_kind(FINDING_SUMMARY)[0]
    assert summary.output_type == "confirmed"
    assert "3 event(s)" in summary.summary
    assert "1 with an assumed" in summary.summary
    assert "1 pair(s)" in summary.summary  # the day/day overlap


def test_finding_rejects_probabilistic_without_confidence() -> None:
    with pytest.raises(ValueError, match="confidence"):
        TimelineFinding(
            kind="x",
            output_type="probabilistic",
            summary="s",
            method_description="m",
            limitations="l",
        )
    with pytest.raises(ValueError, match="confidence"):
        TimelineFinding(kind="x", output_type="confirmed", summary="s", confidence=0.5)


# === module wiring / config ================================================


def test_module_reconciles_via_static_source() -> None:
    source = StaticTimelineSource(
        _event(1, _t(9), entity_ids=(5,)),
        _event(2, _t(10), source="ingestion.network"),
    )
    module = CorrelationTimelineModule(source, _CONFIG)
    result = module.reconcile_case(_CASE)
    assert result.case_id == _CASE
    assert [e.source_row_id for e in result.events] == [1, 2]
    assert module.module_id == "correlation.timeline"


def test_static_source_scopes_by_case() -> None:
    source = StaticTimelineSource(_event(1, _t(9), case_id=1), _event(2, _t(9), case_id=2))
    assert [e.source_row_id for e in source.read(1)] == [1]
    assert source.case_ids() == [1, 2]


def test_config_rejects_invalid_values() -> None:
    with pytest.raises(ValueError, match="skew_threshold"):
        TimelineConfig(skew_threshold_seconds=-1)
    with pytest.raises(ValueError, match="ambiguity_confidence"):
        TimelineConfig(ambiguity_confidence=1.5)
    with pytest.raises(ValueError, match="default_precision"):
        TimelineConfig(default_precision="week")
    with pytest.raises(ValueError, match="invalid precision"):
        TimelineConfig(source_precision={"x": "week"})


def test_config_from_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("TIMELINE_SKEW_THRESHOLD_SECONDS", "5")
    monkeypatch.setenv("TIMELINE_SOURCE_PRECISION", '{"ingestion.darkweb": "day", "x.y": "hour"}')
    config = TimelineConfig.from_env()
    assert config.skew_threshold_seconds == 5.0
    assert config.precision_for("x.y") == "hour"
    assert config.precision_for("unlisted") == SECOND


def test_precision_windows_and_ranking() -> None:
    # A day-precision event's window spans the whole day; a second's spans one second.
    from modules.correlation.timeline import precision_window, windows_overlap

    start, end = precision_window(_t(15, 30, 45), DAY)
    assert start == _t(0) and end == _t(0) + timedelta(days=1)
    assert windows_overlap(_t(1), DAY, _t(23), SECOND) is True  # 23:00 is inside the day
    assert windows_overlap(_t(1), SECOND, _t(2), SECOND) is False


def test_resolve_precision_prefers_attribute_over_source_config() -> None:
    from modules.correlation.timeline import resolve_precision

    config = TimelineConfig(source_precision={"ingestion.darkweb": "day"})
    # A valid per-event attribute wins...
    assert resolve_precision("ingestion.darkweb", {"precision": "second"}, config) == "second"
    # ...an invalid attribute is ignored, falling back to the source config...
    assert resolve_precision("ingestion.darkweb", {"precision": "week"}, config) == "day"
    # ...and an unlisted source falls back to the default.
    assert resolve_precision("analysis.crypto", None, config) == SECOND


def test_precision_window_minute_and_hour_levels() -> None:
    from modules.correlation.timeline import precision_window
    from modules.correlation.timeline.models import HOUR, MINUTE

    m_start, m_end = precision_window(_t(15, 30, 45), MINUTE)
    assert m_start == _t(15, 30, 0) and m_end == _t(15, 31, 0)
    h_start, h_end = precision_window(_t(15, 30, 45), HOUR)
    assert h_start == _t(15, 0, 0) and h_end == _t(16, 0, 0)


def test_reconstruct_local_handles_malformed_offset() -> None:
    # A malformed offset resolves to no zone -> honest UTC fallback (never invents a local).
    assert reconstruct_local(_t(10), "+ab:cd") == "2026-01-01T10:00:00+00:00"


def test_finding_rejects_probabilistic_missing_reasoning() -> None:
    with pytest.raises(ValueError, match="method_description"):
        TimelineFinding(
            kind="x", output_type="probabilistic", summary="s", confidence=0.5, limitations="l"
        )
    with pytest.raises(ValueError, match="limitations"):
        TimelineFinding(
            kind="x",
            output_type="probabilistic",
            summary="s",
            confidence=0.5,
            method_description="m",
        )


def test_config_from_env_ignores_non_dict_precision(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("TIMELINE_SOURCE_PRECISION", "[]")  # valid JSON, not a dict -> ignored
    config = TimelineConfig.from_env()
    assert config.precision_for("ingestion.darkweb") == DAY  # default retained


# === the Postgres reader (fake session) ====================================


class _FakeScalars:
    def __init__(self, rows):
        self._rows = rows

    def all(self):
        return self._rows


class _FakeSession:
    """Returns queued row-lists in call order (entities, rels, findings, pfindings, evidence)."""

    def __init__(self, *results):
        self._queue = list(results)

    def scalars(self, _stmt):
        return _FakeScalars(self._queue.pop(0))


def test_postgres_reader_maps_every_event_table() -> None:
    from types import SimpleNamespace

    from modules.correlation.timeline import PostgresTimelineSource

    entity = SimpleNamespace(
        id=5,
        first_seen=_t(9),
        first_seen_original_tz="Europe/Moscow",
        last_seen=_t(11),
        last_seen_original_tz="Europe/Moscow",
        source_module="analysis.crypto",
        attributes={},
    )
    relationship = SimpleNamespace(
        id=10,
        observed_at=_t(10),
        observed_at_original_tz="UTC",
        source_module="analysis.crypto",
        source_entity_id=5,
        target_entity_id=6,
    )
    finding = SimpleNamespace(
        id=20,
        observed_at=_t(0, day=5),
        observed_at_original_tz="unknown",
        module_id="ingestion.darkweb",
    )
    prob = SimpleNamespace(
        id=21, observed_at=_t(12), observed_at_original_tz="UTC", module_id="analysis.classifier"
    )
    evidence = SimpleNamespace(id=30, acquired_at=_t(8), acquired_at_original_tz="+02:00")

    session = _FakeSession([entity], [relationship], [finding], [prob], [evidence])
    config = TimelineConfig(source_precision={"ingestion.darkweb": "day"})
    events = PostgresTimelineSource(session, config).read(_CASE)  # type: ignore[arg-type]

    by_kind = {e.event_kind: e for e in events}
    # Entity yields BOTH first_seen and last_seen (they differ), each linked by entity id.
    assert by_kind["entity.first_seen"].entity_ids == (5,)
    assert by_kind["entity.last_seen"].entity_ids == (5,)
    # Relationship links BOTH endpoint ids (joinable to the 4.1 graph nodes on those ids).
    assert by_kind["relationship"].entity_ids == (5, 6)
    # Finding/evidence are pure activity: no linked entity, recorded not silent.
    assert by_kind["finding"].entity_ids == () and by_kind["finding"].has_linked_entity is False
    assert by_kind["evidence.acquired"].entity_ids == ()
    # The darkweb finding is day-precision (from config) and its 'unknown' tz is assumed.
    assert by_kind["finding"].precision == DAY and by_kind["finding"].tz_assumed is True
    # Evidence acquisition uses the synthetic source label and its offset tz is kept.
    assert by_kind["evidence.acquired"].source_module == "evidence.acquisition"
    assert by_kind["evidence.acquired"].original_tz == "+02:00"


def test_postgres_reader_omits_last_seen_when_equal_to_first_seen() -> None:
    from types import SimpleNamespace

    from modules.correlation.timeline import PostgresTimelineSource

    entity = SimpleNamespace(
        id=5,
        first_seen=_t(9),
        first_seen_original_tz="UTC",
        last_seen=_t(9),
        last_seen_original_tz="UTC",
        source_module="analysis.crypto",
        attributes={},
    )
    session = _FakeSession([entity], [], [], [], [])
    events = PostgresTimelineSource(session, _CONFIG).read(_CASE)  # type: ignore[arg-type]
    kinds = [e.event_kind for e in events]
    assert kinds == ["entity.first_seen"]  # no duplicate last_seen event


def test_postgres_reader_case_ids() -> None:
    from modules.correlation.timeline import PostgresTimelineSource

    session = _FakeSession([7, 7, 8])
    assert PostgresTimelineSource(session, _CONFIG).case_ids() == [7, 8]  # type: ignore[arg-type]
