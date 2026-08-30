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


# -- structured Sysmon/Windows extraction (the real EID-1 / EID-11 shapes) ---------------------

# Real values from a live EID-1 (Sysmon process-create) alert.
_MD5 = "bfc13856291e4b804d33bbaefc8cb3b5"  # pragma: allowlist secret
_SHA256 = "56cb815f0fda92c4658296692e4f70dee557137528482fe7a834296bfdb710c0"  # noqa: E501  # pragma: allowlist secret
_IMPHASH = "615449a6a25801f47ae0d7578eb950b4"  # pragma: allowlist secret


def _win_hit(
    eventdata: dict[str, Any],
    *,
    agent_ip: str | None = "192.168.19.135",
    full_log: str = "",
    rule_id: str = "92066",
) -> dict[str, Any]:
    """A Windows/Sysmon-shaped hit: agent (with ip) + data.win.eventdata."""
    agent: dict[str, Any] = {"id": "001", "name": "DESKTOP-020FFB0"}
    if agent_ip is not None:
        agent["ip"] = agent_ip
    source: dict[str, Any] = {
        "@timestamp": "2026-08-29T16:15:00.000Z",
        "timestamp": "2026-08-29T09:15:00.000-07:00",
        "rule": {"id": rule_id, "level": 12, "description": "Sysmon event", "groups": ["sysmon"]},
        "agent": agent,
        "full_log": full_log,
        "data": {"win": {"eventdata": eventdata}},
    }
    return {"_id": "win-1", "_index": "wazuh-alerts-4.x-2026.08.29", "_source": source}


def test_eid1_extracts_sha256_and_md5_skips_imphash_no_dupes() -> None:
    """EID-1 with data.win.eventdata.hashes → real SHA-256 + MD5 as file hashes; IMPHASH dropped."""
    hashes = f"MD5={_MD5.upper()},SHA256={_SHA256.upper()},IMPHASH={_IMPHASH.upper()}"
    # The Sysmon full_log ALSO embeds the Hashes line — IMPHASH must not leak in from there either.
    alert = normalize_alert(
        _win_hit(
            {"image": r"C:\Windows\SysWOW64\SecEdit.exe", "hashes": hashes},
            full_log=f"Process Create: Image: C:\\...\\SecEdit.exe Hashes: {hashes}",
        )
    )
    indicators = alert["extracted_indicators"]
    pairs = [(i["value"], i["type"]) for i in indicators]
    assert (_SHA256, "file_hash") in pairs
    assert (_MD5, "file_hash") in pairs
    # IMPHASH is an import hash, never a file digest — it must be absent entirely.
    assert all(i["value"] != _IMPHASH for i in indicators)
    # No duplicates despite the hashes appearing in both the structured field and the full_log.
    assert len(pairs) == len(set(pairs))
    assert pairs.count((_SHA256, "file_hash")) == 1


def test_eid1_also_surfaces_agent_ip_and_image_path() -> None:
    alert = normalize_alert(
        _win_hit({"image": r"C:\Windows\SysWOW64\SecEdit.exe", "hashes": f"SHA256={_SHA256}"})
    )
    pairs = {(i["value"], i["type"]) for i in alert["extracted_indicators"]}
    assert ("192.168.19.135", "ip") in pairs
    assert (r"C:\Windows\SysWOW64\SecEdit.exe", "file_path") in pairs


def test_eid11_no_hashes_yields_ip_and_target_path_but_no_hash() -> None:
    """EID-11 (file-create, no hashes): honest absence of a hash; path is file_path not domain."""
    target = r"C:\Windows\Temp\__PSScriptPolicyTest_hr3useeg.ngz.ps1"
    alert = normalize_alert(
        _win_hit(
            {
                "targetFilename": target,
                "image": r"C:\Windows\SysWOW64\WindowsPowerShell\powershell.exe",
            },
            rule_id="92213",
        )
    )
    indicators = alert["extracted_indicators"]
    types = {i["type"] for i in indicators}
    pairs = {(i["value"], i["type"]) for i in indicators}
    assert ("192.168.19.135", "ip") in pairs
    assert (target, "file_path") in pairs
    # Honest absence: no hashes field → no file hash fabricated.
    assert "file_hash" not in types
    # The target path is NEVER mislabeled as a domain (the alerts.log-as-domain bug).
    assert "domain" not in types
    assert all(i["value"] != target or i["type"] == "file_path" for i in indicators)


def test_loopback_agent_ip_is_skipped_but_lan_ip_kept() -> None:
    loop = normalize_alert(_win_hit({"image": "x"}, agent_ip="127.0.0.1"))
    assert all(i["type"] != "ip" for i in loop["extracted_indicators"])
    lan = normalize_alert(_win_hit({"image": "x"}, agent_ip="10.1.2.3"))
    assert {"value": "10.1.2.3", "type": "ip"} in lan["extracted_indicators"]


# -- file-extension false-positive suppression (the 120/200 inflated "domains") ---------------


def test_filename_tokens_are_not_domains() -> None:
    # Each of these dotted tokens is a FILENAME, not a host — none may be emitted as a domain.
    for token in ("alerts.log", "net.exe", "eventstore.db", "report.wer", "config.conf"):
        assert extract_indicators(f"touched {token} just now") == []


def test_real_domain_still_extracted() -> None:
    inds = extract_indicators("posted the sample to www.virustotal.com for a verdict")
    assert {"value": "www.virustotal.com", "type": "domain"} in inds


def test_domain_with_extension_word_as_nonfinal_label_is_kept() -> None:
    # Only the FINAL label is checked — 'log' mid-name must not suppress a real host.
    inds = extract_indicators("beacon to log.evil.com observed")
    assert {"value": "log.evil.com", "type": "domain"} in inds


def test_mixed_text_keeps_domain_drops_filename() -> None:
    inds = extract_indicators("wrote alerts.log after contacting bad.example.com")
    pairs = {(i["value"], i["type"]) for i in inds}
    assert ("bad.example.com", "domain") in pairs
    assert all(i["value"] != "alerts.log" for i in inds)


def test_mitre_mapping_surfaced_as_string_lists_when_present() -> None:
    hit = _hit(
        rule={
            "id": "92213",
            "level": 12,
            "description": "PowerShell downloaded a file",
            "groups": ["sysmon", "attack"],
            "mitre": {
                "id": ["T1105"],
                "tactic": ["Command and Control"],
                "technique": ["Ingress Tool Transfer"],
            },
        }
    )
    alert = normalize_alert(hit)
    assert alert["rule"]["mitre"] == {
        "id": ["T1105"],
        "tactic": ["Command and Control"],
        "technique": ["Ingress Tool Transfer"],
    }


def test_mitre_absent_keeps_minimal_rule_shape() -> None:
    # No MITRE block on the alert → no fabricated mapping, no empty key.
    alert = normalize_alert(_hit())
    assert "mitre" not in alert["rule"]


def test_mitre_partial_mapping_keeps_only_present_subfields() -> None:
    hit = _hit(
        rule={
            "id": "1",
            "level": 5,
            "description": "d",
            "groups": [],
            "mitre": {"id": ["T1059"], "technique": [], "tactic": ["Execution"]},
        }
    )
    alert = normalize_alert(hit)
    # Empty technique is dropped; only genuinely-present sub-fields remain.
    assert alert["rule"]["mitre"] == {"id": ["T1059"], "tactic": ["Execution"]}


def test_agent_ip_surfaced_on_agent_when_present() -> None:
    hit = _hit(agent={"id": "001", "name": "DESKTOP-1", "ip": "10.1.2.3"})
    alert = normalize_alert(hit)
    assert alert["agent"] == {"id": "001", "name": "DESKTOP-1", "ip": "10.1.2.3"}
    # It is ALSO a searchable indicator (the detail field and the pivot are both real).
    assert {"value": "10.1.2.3", "type": "ip"} in alert["extracted_indicators"]


def test_agent_ip_absent_keeps_minimal_agent_shape() -> None:
    alert = normalize_alert(_hit())
    assert "ip" not in alert["agent"]
