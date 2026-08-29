"""Unit tests for normalize.py — Triage overview.json -> QAIF entities/relationships/findings.

Proves a realistic report maps to the right canonical entities and findings, that EVERYTHING is
probabilistic (R4), and that every finding is attributed to the Triage report (evidence citation).
"""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from core.contracts import EntityType, RelationshipType
from core.evidence.view import EvidenceView
from modules.ingestion.sandbox.normalize import normalize_overview

_NOW = datetime(2026, 1, 2, 3, 4, 5, tzinfo=UTC)
_MODULE_ID = "ingestion.sandbox"
_CONFIDENCE = 0.5

_OVERVIEW: dict[str, Any] = {
    "version": "0.3.0",
    "sample": {
        "id": "250101-abcdef",
        "target": "invoice.exe",
        "sha256": "b" * 64,
        "md5": "c" * 32,
        "size": 12345,
        "score": 10,
    },
    "analysis": {"score": 10, "family": ["lockbit"], "tags": ["family:lockbit"]},
    "targets": [
        {
            "tasks": ["behavioral1"],
            "score": 10,
            "target": "invoice.exe",
            "sha256": "b" * 64,
            "family": ["lockbit"],
            "signatures": [
                {
                    "label": "ransom_note",
                    "name": "Drops ransom note",
                    "score": 10,
                    "ttp": ["T1486"],
                    "desc": "Writes a ransom note to disk",
                }
            ],
            "iocs": {
                "ips": ["203.0.113.7"],
                "domains": ["evil.example.com"],
                "urls": ["http://evil.example.com/gate.php"],
            },
        }
    ],
    "signatures": [
        {
            "label": "persistence",
            "name": "Sets autorun registry key",
            "score": 8,
            "ttp": ["T1547.001"],
        }
    ],
    "extracted": [
        {
            "config": {
                "family": "lockbit",
                "c2": ["198.51.100.9:443", "c2.bad.example"],
                "botnet": "lb01",
                "version": "3.0",
                "mutex": ["Global\\LockBitMtx"],
            }
        }
    ],
    "dropped": [{"sha256": "d" * 64, "md5": "e" * 32, "name": "note.txt"}],
}


def _evidence(tmp_path: Path) -> EvidenceView:
    ref = tmp_path / "overview.json"
    ref.write_text("{}", encoding="utf-8")
    return EvidenceView(
        evidence_id="EV-SB-1",
        sha256="f" * 64,
        copy_path=ref,
        original_filename="overview.json",
        evidence_type="triage-report",
        size_bytes=2,
    )


def _normalize(tmp_path: Path) -> tuple[list[Any], list[Any], list[Any]]:
    return normalize_overview(
        _OVERVIEW,
        evidence=_evidence(tmp_path),
        module_id=_MODULE_ID,
        confidence=_CONFIDENCE,
        when=_NOW,
    )


def test_maps_the_expected_entities(tmp_path: Path) -> None:
    entities, _rels, _findings = _normalize(tmp_path)
    by_type: dict[EntityType, set[str]] = {}
    for e in entities:
        by_type.setdefault(e.entity_type, set()).add(e.normalized_value)

    assert "b" * 64 in by_type[EntityType.FILE_HASH]  # analyzed sample
    assert "d" * 64 in by_type[EntityType.FILE_HASH]  # dropped file
    assert {"203.0.113.7", "198.51.100.9"} <= by_type[
        EntityType.IP
    ]  # contacted + C2 (port stripped)
    assert {"evil.example.com", "c2.bad.example"} <= by_type[EntityType.DOMAIN]
    assert any("gate.php" in url for url in by_type[EntityType.URL])
    assert "Global\\LockBitMtx" in {e.value for e in entities if e.entity_type is EntityType.MUTEX}
    assert "lockbit" in by_type[EntityType.MALWARE_FAMILY]


def test_everything_is_probabilistic(tmp_path: Path) -> None:
    entities, rels, findings = _normalize(tmp_path)
    assert entities and findings
    assert all(e.confidence == _CONFIDENCE for e in entities), (
        "every entity carries a confidence (R4)"
    )
    assert all(r.confidence == _CONFIDENCE for r in rels)
    assert all(f.output_type == "probabilistic" for f in findings)
    assert all(f.confidence == _CONFIDENCE for f in findings)


def test_relationships_link_sample_to_family_and_hosts(tmp_path: Path) -> None:
    _entities, rels, _findings = _normalize(tmp_path)
    types = {r.relationship_type for r in rels}
    assert RelationshipType.CLASSIFIED_AS in types  # sample -> family
    assert RelationshipType.CONNECTED_TO in types  # sample -> C2/contacted hosts
    classified = [r for r in rels if r.relationship_type is RelationshipType.CLASSIFIED_AS]
    assert classified[0].source.entity_type is EntityType.FILE_HASH
    assert classified[0].target.entity_type is EntityType.MALWARE_FAMILY


def test_findings_cite_the_triage_report(tmp_path: Path) -> None:
    _entities, _rels, findings = _normalize(tmp_path)
    # There is a summary finding, a family finding, and one finding per signature.
    assert len(findings) >= 4
    for f in findings:
        assert f.evidence_id == "EV-SB-1"  # attributed to the case evidence
        assert "250101-abcdef" in f.method_description  # cites the Triage sample id
        assert f.limitations.strip()  # a sandbox result always states how it can be wrong
    assert any("Drops ransom note" in f.summary for f in findings)  # a signature finding
    assert any("lockbit" in f.summary.lower() for f in findings)  # the family finding


def test_signature_finding_carries_mitre_ttp(tmp_path: Path) -> None:
    _entities, _rels, findings = _normalize(tmp_path)
    assert any("T1486" in f.summary for f in findings), "MITRE ATT&CK technique should be surfaced"


def test_empty_report_yields_only_a_summary_finding(tmp_path: Path) -> None:
    entities, rels, findings = normalize_overview(
        {}, evidence=_evidence(tmp_path), module_id=_MODULE_ID, confidence=_CONFIDENCE, when=_NOW
    )
    assert entities == [] and rels == []
    assert len(findings) == 1 and findings[0].output_type == "probabilistic"


def test_dedups_a_host_seen_as_both_c2_and_contacted(tmp_path: Path) -> None:
    overview = {
        "sample": {"id": "x", "sha256": "b" * 64},
        "extracted": [{"config": {"c2": ["203.0.113.7"]}}],
        "targets": [{"iocs": {"ips": ["203.0.113.7"]}}],
    }
    entities, _rels, _findings = normalize_overview(
        overview,
        evidence=_evidence(tmp_path),
        module_id=_MODULE_ID,
        confidence=_CONFIDENCE,
        when=_NOW,
    )
    ip_entities = [e for e in entities if e.entity_type is EntityType.IP]
    assert len(ip_entities) == 1, "the same host from two sections must dedup to one entity"


def test_tolerates_malformed_sections(tmp_path: Path) -> None:
    # Oddly-typed sections must yield nothing rather than raising (defensive parsing).
    overview = {
        "sample": {"id": "x", "sha256": "b" * 64},
        "extracted": "not-a-list",
        "targets": [{"iocs": "not-a-dict"}, "not-a-dict"],
        "signatures": [{"no_name": True}, "junk"],
        "dropped": ["not-a-dict", {"no_sha": 1}],
        "analysis": {"family": [None, "", "lockbit"]},
    }
    entities, _rels, findings = normalize_overview(
        overview,
        evidence=_evidence(tmp_path),
        module_id=_MODULE_ID,
        confidence=_CONFIDENCE,
        when=_NOW,
    )
    families = {e.normalized_value for e in entities if e.entity_type is EntityType.MALWARE_FAMILY}
    assert families == {"lockbit"}  # empty/None family labels are dropped
    assert findings  # a summary finding is always produced


def test_unclassifiable_host_is_skipped_not_guessed(tmp_path: Path) -> None:
    overview = {
        "sample": {"id": "x", "sha256": "b" * 64},
        "extracted": [{"config": {"c2": ["not a host", ""]}}],
    }
    entities, _rels, _findings = normalize_overview(
        overview,
        evidence=_evidence(tmp_path),
        module_id=_MODULE_ID,
        confidence=_CONFIDENCE,
        when=_NOW,
    )
    assert not [e for e in entities if e.entity_type in (EntityType.IP, EntityType.DOMAIN)]


def test_port_only_stripped_from_ipv4_not_ipv6(tmp_path: Path) -> None:
    # A bare IPv6 literal (many colons) must NOT have its last group mistaken for a port.
    overview = {"iocs": {"ips": ["2001:db8::1"]}, "sample": {"id": "x", "sha256": "b" * 64}}
    entities, _rels, _findings = normalize_overview(
        overview,
        evidence=_evidence(tmp_path),
        module_id=_MODULE_ID,
        confidence=_CONFIDENCE,
        when=_NOW,
    )
    ips = {e.normalized_value for e in entities if e.entity_type is EntityType.IP}
    assert "2001:db8::1" in ips
