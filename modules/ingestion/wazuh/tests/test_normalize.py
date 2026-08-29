"""Unit tests for normalize_alert / extract_indicators: R8 timestamps + indicator extraction."""

from __future__ import annotations

from typing import Any

from modules.ingestion.wazuh import extract_indicators, normalize_alert


def _hit(**source: object) -> dict[str, Any]:
    base: dict[str, Any] = {
        "@timestamp": "2026-08-29T16:15:00.000Z",
        "timestamp": "2026-08-29T09:15:00.000-07:00",
        "rule": {"id": "5710", "level": 5, "description": "sshd auth failure", "groups": ["auth"]},
        "agent": {"id": "001", "name": "web-01"},
        "full_log": "Aug 29 09:15:00 web-01 sshd[42]: Failed password from 203.0.113.5 port 22",
    }
    base.update(source)
    return {"_id": "alert-1", "_index": "wazuh-alerts-4.x-2026.08.29", "_source": base}


def test_rule_agent_and_full_log_are_mapped() -> None:
    alert = normalize_alert(_hit())
    assert alert["id"] == "alert-1"
    assert alert["index"] == "wazuh-alerts-4.x-2026.08.29"
    assert alert["rule"] == {
        "id": "5710",
        "level": 5,
        "description": "sshd auth failure",
        "groups": ["auth"],
    }
    assert alert["agent"] == {"id": "001", "name": "web-01"}
    assert "Failed password" in alert["full_log"]


def test_r8_timestamps_utc_z_and_original_offset_preserved() -> None:
    alert = normalize_alert(_hit())
    # @timestamp → normalized_utc with a trailing Z (already UTC).
    assert alert["normalized_utc"] == "2026-08-29T16:15:00.000Z"
    # The original "timestamp" field keeps its offset verbatim (R8 provenance).
    assert alert["original_timestamp"] == "2026-08-29T09:15:00.000-07:00"


def test_normalized_utc_adds_z_when_offset_is_plus_zero() -> None:
    alert = normalize_alert(_hit(**{"@timestamp": "2026-08-29T16:15:00+00:00"}))
    assert alert["normalized_utc"] == "2026-08-29T16:15:00Z"


def test_extracted_indicators_pulls_ip_from_full_log() -> None:
    alert = normalize_alert(_hit())
    indicators = alert["extracted_indicators"]
    assert {"value": "203.0.113.5", "type": "ip"} in indicators


def test_extracted_indicators_pulls_hash_and_domain_from_data() -> None:
    sha256 = "a" * 64
    alert = normalize_alert(
        _hit(
            full_log="malware detected",
            data={"sha256": sha256, "url": "http://evil.example/x", "hostname": "bad.example.com"},
        )
    )
    pairs = {(i["value"], i["type"]) for i in alert["extracted_indicators"]}
    assert (sha256, "file_hash") in pairs
    assert ("http://evil.example/x", "url") in pairs
    assert ("bad.example.com", "domain") in pairs


def test_extract_indicators_empty_when_none_present() -> None:
    assert extract_indicators("Aug 29 sshd session opened for user root") == []


def test_extract_indicators_dedups() -> None:
    text = "from 203.0.113.5 ... again 203.0.113.5"
    indicators = extract_indicators(text)
    assert indicators.count({"value": "203.0.113.5", "type": "ip"}) == 1


def test_malformed_hit_degrades_without_raising() -> None:
    """A missing _source / odd shapes must not crash the feed — degrade to empty values."""
    alert = normalize_alert({"_id": "x"})
    assert alert["id"] == "x"
    assert alert["rule"] == {"id": "", "level": None, "description": "", "groups": []}
    assert alert["agent"] == {"id": "", "name": ""}
    assert alert["normalized_utc"] is None
    assert alert["extracted_indicators"] == []
