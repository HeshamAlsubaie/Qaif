"""Tests for core.contracts.finding — Finding model (R4 evidence-of-reasoning)."""

from datetime import UTC, datetime, timedelta, timezone

import pytest
from pydantic import ValidationError

from core.contracts import Finding

AWARE = datetime(2024, 1, 1, tzinfo=UTC)
NAIVE = datetime(2024, 1, 1)  # noqa: DTZ001 (intentionally naive)


def make_finding(**overrides):
    base = {
        "summary": "Host X contacted C2 Y",
        "timestamp": AWARE,
        "evidence_id": "ev-1",
        "module_id": "network.zeek",
        "output_type": "confirmed",
    }
    base.update(overrides)
    return Finding(**base)


def test_confirmed_finding_needs_no_method_or_limitations():
    finding = make_finding()
    assert finding.method_description == ""
    assert finding.limitations == ""


def test_missing_evidence_id_rejected():
    with pytest.raises(ValidationError):
        Finding(summary="s", timestamp=AWARE, module_id="m", output_type="confirmed")


def test_empty_evidence_id_rejected():
    with pytest.raises(ValidationError):
        make_finding(evidence_id="")


def test_missing_module_id_rejected():
    with pytest.raises(ValidationError):
        Finding(summary="s", timestamp=AWARE, evidence_id="e", output_type="confirmed")


def test_empty_module_id_rejected():
    with pytest.raises(ValidationError):
        make_finding(module_id="")


def test_naive_timestamp_rejected():
    with pytest.raises(ValidationError):
        make_finding(timestamp=NAIVE)


def test_non_utc_timestamp_converted_and_offset_recorded():
    minus_five = datetime(2024, 1, 1, 7, 0, 0, tzinfo=timezone(timedelta(hours=-5)))
    finding = make_finding(timestamp=minus_five)
    assert finding.timestamp == datetime(2024, 1, 1, 12, 0, 0, tzinfo=UTC)
    assert finding.timestamp_original_tz == "-05:00"


def test_utc_timestamp_records_utc_provenance():
    assert make_finding().timestamp_original_tz == "UTC"


def test_probabilistic_finding_requires_method_description():
    with pytest.raises(ValidationError):
        make_finding(
            output_type="probabilistic",
            method_description="",
            limitations="may miss encrypted flows",
        )


def test_probabilistic_finding_requires_limitations():
    with pytest.raises(ValidationError):
        make_finding(
            output_type="probabilistic",
            method_description="beaconing interval analysis",
            limitations="",
        )


def test_probabilistic_finding_with_all_fields_ok():
    finding = make_finding(
        output_type="probabilistic",
        confidence=0.7,
        method_description="beaconing interval analysis",
        limitations="may miss jittered beacons",
    )
    assert finding.output_type == "probabilistic"
    assert finding.confidence == 0.7


def test_probabilistic_finding_requires_confidence():
    with pytest.raises(ValidationError, match="confidence"):
        make_finding(
            output_type="probabilistic",
            method_description="interval analysis",
            limitations="may miss jittered beacons",
        )


def test_confirmed_finding_with_confidence_rejected():
    with pytest.raises(ValidationError, match="confidence"):
        make_finding(output_type="confirmed", confidence=0.9)


def test_confirmed_finding_confidence_defaults_none():
    assert make_finding().confidence is None


def test_probabilistic_finding_whitespace_only_method_rejected():
    with pytest.raises(ValidationError):
        make_finding(
            output_type="probabilistic",
            method_description="   ",
            limitations="real limitations",
        )


def test_invalid_output_type_rejected():
    with pytest.raises(ValidationError):
        make_finding(output_type="guess")
