"""Tests for the CTI ingestion module (modules.ingestion.cti).

MISP is mocked for unit tests: a fake source returns fixture STIX 2.1 bundles, so
the mapping and the INGEST/ENRICHMENT boundary are exercised without a live server.
One integration test (``@pytest.mark.integration``) runs against a real MISP
container; it is deselected by default.
"""

from __future__ import annotations

import os
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

from core.contracts import (
    Entity,
    EntityType,
    ForensicModule,
    ModuleRegistry,
    ModuleResult,
    RelationshipType,
    validate_result,
)
from core.evidence.view import EvidenceView
from modules.ingestion.cti import (
    CachingSource,
    CtiConfig,
    CtiConfigError,
    CtiModule,
)
from modules.ingestion.cti.cache import QueryCache, RateLimiter, cache_key
from modules.ingestion.cti.sigma import extract_techniques
from modules.ingestion.cti.stix import map_bundle

_HASH = (
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"  # pragma: allowlist secret
)

# A STIX 2.1 bundle a source would return for a matching hash: the observable, a
# MITRE technique, a threat-actor, a campaign, an attribution relationship — and a
# 'note' object that must be ignored (never mapped to an invented entity type).
STIX_BUNDLE: dict[str, Any] = {
    "type": "bundle",
    "objects": [
        {
            "type": "file",
            "id": "file--1",
            "hashes": {"SHA-256": _HASH},
            "created": "2021-05-01T00:00:00Z",
        },
        {
            "type": "attack-pattern",
            "id": "attack-pattern--1",
            "name": "Command and Scripting Interpreter",
            "external_references": [{"source_name": "mitre-attack", "external_id": "T1059"}],
        },
        {"type": "threat-actor", "id": "threat-actor--1", "name": "APT-TEST"},
        {"type": "campaign", "id": "campaign--1", "name": "Operation Test"},
        {
            "type": "relationship",
            "id": "relationship--1",
            "relationship_type": "attributed-to",
            "source_ref": "campaign--1",
            "target_ref": "threat-actor--1",
        },
        {"type": "note", "id": "note--1", "content": "unsupported STIX type, must be ignored"},
    ],
}
_EMPTY: dict[str, Any] = {"type": "bundle", "objects": []}


class FakeSource:
    """A CtiSource stub returning a preset bundle only for matching values."""

    def __init__(self, name: str, match_value: str, bundle: dict[str, Any]) -> None:
        self.name = name
        self._match = match_value
        self._bundle = bundle
        self.calls: list[tuple[str, str]] = []

    def query(self, entity_type: str, value: str) -> dict[str, Any]:
        self.calls.append((entity_type, value))
        return self._bundle if value == self._match else dict(_EMPTY)


def _misp() -> FakeSource:
    return FakeSource("misp", _HASH, STIX_BUNDLE)


def _module(sources: list[Any] | None = None) -> CtiModule:
    return CtiModule(CtiConfig(), sources=sources if sources is not None else [_misp()])


def _evidence(tmp_path: Path, lines: list[str], *, evidence_type: str = "ioc") -> EvidenceView:
    path = tmp_path / "iocs.txt"
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return EvidenceView(
        evidence_id="EV-1",
        sha256="a" * 64,
        copy_path=path,
        original_filename="iocs.txt",
        evidence_type=evidence_type,
        size_bytes=path.stat().st_size,
    )


def _hash_entity() -> Entity:
    now = datetime.now(UTC)
    return Entity.model_validate(
        {
            "entity_type": EntityType.FILE_HASH,
            "value": _HASH,
            "first_seen": now,
            "last_seen": now,
            "source_module": "ingestion.ioc",
        }
    )


# --- STIX mapping -----------------------------------------------------------


def test_stix_objects_map_to_canonical_entities_and_stix_never_leaks() -> None:
    entities, relationships = map_bundle(STIX_BUNDLE)
    by_type = {e.entity_type: e.value for e in entities}
    assert by_type[EntityType.FILE_HASH] == _HASH
    assert by_type[EntityType.MITRE_TECHNIQUE] == "T1059"
    assert by_type[EntityType.THREAT_ACTOR] == "APT-TEST"
    assert by_type[EntityType.CAMPAIGN] == "Operation Test"
    # Every mapped type is a canonical §5 EntityType — no "indicator"/"note"/"stix".
    assert all(e.entity_type in set(EntityType) for e in entities)
    assert relationships[0].relationship_type is RelationshipType.ATTRIBUTED_TO


@pytest.mark.parametrize(
    ("pattern", "expected_type", "expected_value"),
    [
        ("[ipv4-addr:value = '8.8.8.8']", EntityType.IP, "8.8.8.8"),
        ("[domain-name:value = 'evil.test']", EntityType.DOMAIN, "evil.test"),
        (f"[file:hashes.'SHA-256' = '{_HASH}']", EntityType.FILE_HASH, _HASH),
    ],
)
def test_stix_indicator_patterns_map(
    pattern: str, expected_type: EntityType, expected_value: str
) -> None:
    bundle = {
        "type": "bundle",
        "objects": [{"type": "indicator", "id": "indicator--1", "pattern": pattern}],
    }
    entities, _ = map_bundle(bundle)
    assert (entities[0].entity_type, entities[0].value) == (expected_type, expected_value)


def test_stix_file_falls_back_to_weaker_hash() -> None:
    bundle = {
        "type": "bundle",
        "objects": [{"type": "file", "id": "file--2", "hashes": {"MD5": "a" * 32}}],
    }
    entities, _ = map_bundle(bundle)
    assert entities[0].entity_type is EntityType.FILE_HASH
    assert entities[0].attributes["hash_type"] == "md5"


def test_map_bundle_ignores_malformed_and_unsupported_objects() -> None:
    bundle = {
        "objects": [
            "not-a-dict",
            {"id": "no-type"},  # missing type
            {"type": "file", "id": "file--x", "hashes": {}},  # no usable hash
            {
                "type": "indicator",
                "id": "ind--x",
                "pattern": "[url:value = 'http://x']",
            },  # unsupported
            {"type": "attack-pattern", "id": "ap--x"},  # no external_id, no name
            {"type": "ipv4-addr", "id": "ip--x"},  # no value
            {  # relationship with a non-string ref -> not emitted
                "type": "relationship",
                "relationship_type": "attributed-to",
                "source_ref": 123,
                "target_ref": "x",
            },
        ]
    }
    entities, relationships = map_bundle(bundle)
    assert entities == []
    assert relationships == []


# --- INGEST -----------------------------------------------------------------


def test_ingest_creates_only_case_observed_entities(tmp_path: Path) -> None:
    result = _module().analyze(_evidence(tmp_path, [_HASH, "8.8.8.8"]), tmp_path)
    kinds = {e.entity_type for e in result.entities}
    values = {e.value for e in result.entities}
    assert EntityType.FILE_HASH in kinds  # the matched, case-observed indicator joins
    assert _HASH in values
    # The unmatched 8.8.8.8 is not emitted (extraction is another module's job).
    assert "8.8.8.8" not in values
    # Actors, campaigns, AND MITRE techniques from the CTI event are context — they
    # are NOT graph entities, and the connector emits no relationships at all.
    assert not any(
        e.entity_type in {EntityType.THREAT_ACTOR, EntityType.CAMPAIGN, EntityType.MITRE_TECHNIQUE}
        for e in result.entities
    )
    assert result.relationships == []
    assert result.findings
    assert "NOT a determination that it is malicious" in result.findings[0].summary


def test_cti_match_adds_zero_mitre_technique_entities_and_records_them_in_findings(
    tmp_path: Path,
) -> None:
    # A CTI event carrying MITRE technique T1059 must NOT seed the graph with a
    # MitreTechnique entity (that would let Prompt 4.3 attribution score imported
    # context against actor profiles). The technique is context, recorded in a
    # Finding with evidence_id provenance.
    result = _module().analyze(_evidence(tmp_path, [_HASH]), tmp_path)
    assert [e for e in result.entities if e.entity_type is EntityType.MITRE_TECHNIQUE] == []
    assert result.relationships == []
    finding = result.findings[0]
    assert "T1059" in finding.summary
    assert finding.evidence_id == "EV-1"  # provenance
    assert finding.output_type == "confirmed"


def test_sigma_techniques_go_to_findings_not_entities(tmp_path: Path) -> None:
    rule = (
        "title: t\ntags:\n  - attack.t1059\n  - attack.execution\nlogsource: {category: process}\n"
    )
    evidence = _evidence(tmp_path, [rule], evidence_type="sigma")
    result = _module(sources=[FakeSource("misp", "none", _EMPTY)]).analyze(evidence, tmp_path)
    # No MitreTechnique entities — Sigma references are reference context, not case
    # observations. The technique appears in a Finding with evidence_id provenance.
    assert [e for e in result.entities if e.entity_type is EntityType.MITRE_TECHNIQUE] == []
    assert result.relationships == []
    sigma_findings = [f for f in result.findings if "T1059" in f.summary]
    assert sigma_findings and sigma_findings[0].evidence_id == "EV-1"


# --- ENRICHMENT: the boundary ----------------------------------------------


def test_enrichment_adds_attributes_and_findings_but_zero_entities_or_relationships() -> None:
    module = _module()
    target = _hash_entity()
    case_entities: list[Entity] = [target]
    case_relationships: list[Any] = []
    case_findings: list[Any] = []
    before_entities, before_relationships = len(case_entities), len(case_relationships)

    result = module.enrich(target, evidence_id="EV-1")

    # Structurally incapable of adding graph nodes/edges.
    assert not hasattr(result, "entities")
    assert not hasattr(result, "relationships")

    # Apply it the way the core would: replace the entity in place, append findings.
    case_entities[0] = result.apply_to(target)
    case_findings.extend(result.findings)

    assert len(case_entities) == before_entities  # ZERO new entities
    assert len(case_relationships) == before_relationships  # ZERO new relationships
    assert len(case_findings) >= 1  # context findings added
    merged = case_entities[0].attributes
    assert merged["cti_matched"] is True
    assert "APT-TEST" in merged["cti_associated_actors"]
    assert "T1059" in merged["cti_related_techniques"]
    assert case_entities[0].entity_type is target.entity_type  # same identity


def test_enrichment_on_unmatched_entity_is_not_a_failure() -> None:
    module = _module(sources=[FakeSource("misp", "no-match", STIX_BUNDLE)])
    result = module.enrich(_hash_entity(), evidence_id="EV-1")
    assert result.attributes["cti_matched"] is False
    assert result.findings == ()


# --- optional OpenCTI absence ----------------------------------------------


def test_module_works_with_misp_alone_when_opencti_absent(tmp_path: Path) -> None:
    # Only MISP configured (no OpenCTI source) — must not fail.
    module = _module(sources=[_misp()])
    assert not module._config.opencti_configured
    result = module.analyze(_evidence(tmp_path, [_HASH]), tmp_path)
    assert any(e.value == _HASH for e in result.entities)


def test_opencti_config_detection() -> None:
    assert CtiConfig(opencti_url="http://x", opencti_token="t").opencti_configured is True
    assert CtiConfig(opencti_url="http://x").opencti_configured is False


# --- caching + rate limiting ------------------------------------------------


def test_cache_prevents_duplicate_query_on_rerun(tmp_path: Path) -> None:
    inner = _misp()
    cache = QueryCache(tmp_path / "cache", ttl_seconds=3600)
    limiter = RateLimiter(0.0, sleep=lambda _s: None)
    cached = CachingSource(inner, cache, limiter)

    first = cached.query("FileHash", _HASH)
    second = cached.query("FileHash", _HASH)  # re-run: served from cache
    assert first == second
    assert len(inner.calls) == 1  # the wrapped source was queried only once


def test_module_reuses_cache_across_calls(tmp_path: Path) -> None:
    inner = _misp()
    cached = CachingSource(
        inner, QueryCache(tmp_path / "c", ttl_seconds=3600), RateLimiter(0.0, sleep=lambda _s: None)
    )
    module = _module(sources=[cached])
    module.enrich(_hash_entity(), evidence_id="EV-1")
    module.enrich(_hash_entity(), evidence_id="EV-1")
    assert len(inner.calls) == 1


def test_cache_expires_after_ttl(tmp_path: Path) -> None:
    clock = {"t": 1000.0}
    cache = QueryCache(tmp_path / "c", ttl_seconds=10, clock=lambda: clock["t"])
    cache.put(cache_key("misp", "FileHash", _HASH), STIX_BUNDLE)
    assert cache.get(cache_key("misp", "FileHash", _HASH)) is not None
    clock["t"] += 20  # past TTL
    assert cache.get(cache_key("misp", "FileHash", _HASH)) is None


def test_rate_limiter_sleeps_to_enforce_interval() -> None:
    slept: list[float] = []
    ticks = iter([0.0, 0.0, 0.2])  # start, second acquire "now", post-sleep
    limiter = RateLimiter(1.0, sleep=slept.append, clock=lambda: next(ticks))
    limiter.acquire()  # first call, no wait
    limiter.acquire()  # 0.0 elapsed < 1.0 -> sleeps ~1.0
    assert slept and slept[0] == pytest.approx(1.0)


# --- sigma unit -------------------------------------------------------------


def test_extract_techniques_from_sigma() -> None:
    text = "title: r\ntags:\n  - attack.t1055.001\n  - attack.defense_evasion\n  - ATTACK.T1059\n"
    assert extract_techniques(text) == ["T1055.001", "T1059"]
    assert extract_techniques("not: [valid: yaml") == []


def test_read_indicators_skips_comments_blanks_and_unclassifiable() -> None:
    from modules.ingestion.cti.module import _read_indicators

    parsed = _read_indicators("# comment\n\nnot an indicator!!!\n8.8.8.8\nevil.test\n")
    assert [(t, v) for t, v in parsed] == [
        (EntityType.IP, "8.8.8.8"),
        (EntityType.DOMAIN, "evil.test"),
    ]


def test_source_constructors_store_config() -> None:
    from modules.ingestion.cti.sources import MispSource, OpenCtiSource

    assert MispSource("https://misp.local", "k").name == "misp"
    assert OpenCtiSource("https://opencti.local", "t").name == "opencti"


# --- confirmed output + contract conformance -------------------------------


def test_confirmed_output_has_no_confidence(tmp_path: Path) -> None:
    result = _module().analyze(_evidence(tmp_path, [_HASH]), tmp_path)
    assert all(e.confidence is None for e in result.entities)
    assert all(r.confidence is None for r in result.relationships)
    validate_result("confirmed", result)


def test_contract_rejects_confirmed_module_emitting_confidence() -> None:
    module = build_module_no_sources()
    when = datetime(2024, 1, 1, tzinfo=UTC)
    entity = Entity.model_validate(
        {
            "entity_type": EntityType.FILE_HASH,
            "value": _HASH,
            "first_seen": when,
            "last_seen": when,
            "source_module": module.module_id,
            "confidence": 0.9,
        }
    )
    with pytest.raises(ValueError, match="confirmed"):
        validate_result(
            module.output_type, ModuleResult(output_type=module.output_type, entities=[entity])
        )


def build_module_no_sources() -> CtiModule:
    return CtiModule(CtiConfig(), sources=[_misp()])


def test_supports_gates_on_ingest_and_entity_reference(tmp_path: Path) -> None:
    module = _module()
    assert module.supports(_evidence(tmp_path, [_HASH], evidence_type="ioc")) is True
    assert module.supports(_evidence(tmp_path, [_HASH], evidence_type="sigma")) is True
    assert module.supports(_evidence(tmp_path, [_HASH], evidence_type="entity-reference")) is True
    # A binary type whose filename is not a text extension is not supported.
    pcap = EvidenceView(
        evidence_id="EV-1",
        sha256="a" * 64,
        copy_path=tmp_path / "capture.pcap",
        original_filename="capture.pcap",
        evidence_type="pcap",
        size_bytes=0,
    )
    assert module.supports(pcap) is False


def test_module_conformance_and_registration() -> None:
    module = _module()
    assert isinstance(module, ForensicModule)
    assert module.module_id == "ingestion.cti"
    assert module.output_type == "confirmed"
    registry = ModuleRegistry()
    registry.register(module)
    assert "ingestion.cti" in registry


def test_default_sources_require_misp_configured() -> None:
    # Constructing with no sources and no MISP config fails loudly (build_sources).
    with pytest.raises(CtiConfigError):
        CtiModule(CtiConfig())


def test_config_from_env(monkeypatch: pytest.MonkeyPatch) -> None:
    for key in ("MISP_URL", "MISP_KEY", "OPENCTI_URL", "OPENCTI_TOKEN", "CTI_CACHE_DIR"):
        monkeypatch.delenv(key, raising=False)
    monkeypatch.setenv("MISP_URL", "https://misp.local")
    monkeypatch.setenv("MISP_KEY", "k")
    monkeypatch.setenv("CTI_CACHE_DIR", "/tmp/qaif-cti")
    config = CtiConfig.from_env()
    assert config.misp_url == "https://misp.local"
    assert config.misp_key == "k"
    assert config.opencti_configured is False
    assert config.cache_dir == Path("/tmp/qaif-cti")  # noqa: S108 (test env value)


# --- integration (real MISP) -----------------------------------------------


@pytest.mark.integration
def test_integration_real_misp() -> None:
    url, key = os.environ.get("MISP_URL"), os.environ.get("MISP_KEY")
    if not (url and key):
        pytest.skip("MISP_URL / MISP_KEY not set for the real-MISP integration test")
    from modules.ingestion.cti.sources import MispSource

    bundle = MispSource(url, key, verify_tls=False).query("FileHash", _HASH)
    assert bundle.get("type") == "bundle"  # a real MISP returned a STIX 2.1 bundle
