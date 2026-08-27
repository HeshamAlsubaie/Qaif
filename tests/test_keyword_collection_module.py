"""Tests for the keyword-collection fan-out orchestrator (modules.analysis.keyword_collection).

The source backends are mocked for unit tests: fake keyword-search sources return normalized
:class:`KeywordHit` objects (exercising the fan-out, merge, one-custody-record, and finding
logic), and fake HTTP/feed clients exercise the three thin search seams added to the reused
modules. Every claim the task makes has a test that proves it:

* one keyword fans out to all 3 searchable sources and merges into one collection / one custody;
* VirusTotal and Shodan are recorded as excluded-with-reason findings, not silently dropped;
* a source returning zero hits emits a "no results" finding;
* hits carry per-source provenance and confidence;
* a MalwareFamily from a keyword hit is the same §5 type the classifier emits (and merges);
* a probabilistic entity without confidence is rejected by the contract;
* a source failure is surfaced as a ModuleError + finding, never swallowed;
* NO open-web / scraping / arbitrary-URL-fetch code path exists (asserted structurally).

Integration tests (``@pytest.mark.integration``) fan a real keyword out live across
Ransomware.live + OTX + MalwareBazaar; co-located under the module, deselected by default.
"""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path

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
from modules.analysis.classifier.sources import MalwareBazaarSearchResult, MalwareBazaarSource
from modules.analysis.crypto.errors import DataSourceError
from modules.analysis.keyword_collection import (
    KeywordCollectionConfig,
    KeywordCollectionModule,
    KeywordHit,
    KeywordReferenceError,
    MalwareBazaarSearch,
    OtxPulseSearch,
    RansomwareLiveSearch,
    build_module,
)
from modules.analysis.keyword_collection.sources import EntitySpec, RelationshipSpec
from modules.analysis.osint.sources import OtxPulseHit, OtxSource
from modules.ingestion.darkweb.config import DarkwebConfig
from modules.ingestion.darkweb.feeds import LeakClaim
from modules.ingestion.darkweb.module import DarkwebModule

_RL = "Ransomware.live"
_OTX = "OTX"
_MB = "MalwareBazaar"


# --- fakes -----------------------------------------------------------------


class FakeSearchSource:
    """An injectable KeywordSearchSource returning queued hits or raising, counting calls."""

    def __init__(self, source_name, hits=None, error=None):
        self.source_name = source_name
        self._hits = list(hits or [])
        self._error = error
        self.calls = 0

    def search(self, keyword):
        self.calls += 1
        if self._error is not None:
            raise self._error
        return list(self._hits)


# --- hit builders ----------------------------------------------------------


def _victim_hit(victim="ACME Corp", group="lockbit") -> KeywordHit:
    return KeywordHit(
        source=_RL,
        title=victim,
        kind="victim-claim",
        reference="https://data.ransomware.live/victims.json",
        entities=(
            EntitySpec(EntityType.VICTIM_ORG, victim, {"group": group}),
            EntitySpec(EntityType.ALIAS, group, {"role": "ransomware-group"}),
        ),
        relationships=(
            RelationshipSpec(
                RelationshipType.CLAIMED,
                (EntityType.ALIAS, group),
                (EntityType.VICTIM_ORG, victim),
            ),
        ),
    )


def _pulse_hit(name="LockBit activity", family="lockbit", actor=None) -> KeywordHit:
    entities = [EntitySpec(EntityType.MALWARE_FAMILY, family, {"basis": "OTX"})]
    if actor is not None:
        entities.append(EntitySpec(EntityType.THREAT_ACTOR, actor, {"basis": "OTX adversary"}))
    return KeywordHit(
        source=_OTX, title=name, kind="pulse", reference="pid-1", entities=tuple(entities)
    )


def _mb_hit(family="lockbit", sample_count=3) -> KeywordHit:
    return KeywordHit(
        source=_MB,
        title=family,
        kind="malware_family",
        reference="get_siginfo",
        entities=(
            EntitySpec(
                EntityType.MALWARE_FAMILY, family, {"sample_count": sample_count, "basis": "MB"}
            ),
        ),
    )


# --- evidence / module helpers ---------------------------------------------


def _evidence(tmp_path: Path, reference: str, *, evidence_type: str = "keyword") -> EvidenceView:
    ref = tmp_path / "ref.txt"
    ref.write_text(reference, encoding="utf-8")
    return EvidenceView(
        evidence_id="EV-KC",
        sha256="b" * 64,
        copy_path=ref,
        original_filename="ref.txt",
        evidence_type=evidence_type,
        size_bytes=ref.stat().st_size,
    )


def _module(*, rl=None, otx=None, mb=None, **cfg) -> KeywordCollectionModule:
    def _wrap(name, spec):
        if isinstance(spec, Exception):
            return FakeSearchSource(name, error=spec)
        return FakeSearchSource(name, hits=spec)

    return KeywordCollectionModule(
        KeywordCollectionConfig(**cfg),
        sources=[_wrap(_RL, rl), _wrap(_OTX, otx), _wrap(_MB, mb)],
    )


def _types(result: ModuleResult) -> set[EntityType]:
    return {e.entity_type for e in result.entities}


def _collection_finding(result: ModuleResult):
    return next(f for f in result.findings if "keyword collection for" in f.summary.lower())


# === fan-out + one collection / one custody record =========================


def test_keyword_fans_out_to_all_three_and_merges_one_collection(tmp_path: Path) -> None:
    module = _module(rl=[_victim_hit()], otx=[_pulse_hit()], mb=[_mb_hit()])
    result = module.analyze(_evidence(tmp_path, "lockbit"), tmp_path)
    # Exactly ONE collection/custody finding, and it names all three queried sources.
    collections = [f for f in result.findings if "keyword collection for" in f.summary.lower()]
    assert len(collections) == 1
    for name in (_RL, _OTX, _MB):
        assert name in collections[0].summary
    # ONE custody unit: every finding and relationship is tied to the single input evidence_id.
    assert {f.evidence_id for f in result.findings} == {"EV-KC"}
    assert all(r.evidence_id == "EV-KC" for r in result.relationships)
    # Hits from all three sources merged into one entity set.
    assert {EntityType.VICTIM_ORG, EntityType.ALIAS, EntityType.MALWARE_FAMILY} <= _types(result)


def test_each_searchable_source_is_queried_exactly_once(tmp_path: Path) -> None:
    sources = [
        FakeSearchSource(_RL, [_victim_hit()]),
        FakeSearchSource(_OTX, []),
        FakeSearchSource(_MB, []),
    ]
    module = KeywordCollectionModule(KeywordCollectionConfig(), sources=sources)
    module.analyze(_evidence(tmp_path, "lockbit"), tmp_path)
    assert [s.calls for s in sources] == [1, 1, 1]


# === VT + Shodan recorded as excluded-with-reason, not dropped =============


def test_vt_and_shodan_recorded_as_excluded_with_reason(tmp_path: Path) -> None:
    result = _module().analyze(_evidence(tmp_path, "lockbit"), tmp_path)
    excluded = [
        f for f in result.findings if "not keyword-searchable on current tier" in f.summary.lower()
    ]
    assert len(excluded) == 2
    joined = " ".join(f.summary for f in excluded)
    assert "VirusTotal" in joined and "Shodan" in joined
    # The REASON is recorded, not just the name.
    assert any("paid" in f.summary.lower() for f in excluded)  # VT
    assert any("credits" in f.summary.lower() for f in excluded)  # Shodan


# === zero hits is a finding, not silence ===================================


def test_source_with_zero_hits_emits_no_results_finding(tmp_path: Path) -> None:
    result = _module(rl=[_victim_hit()], otx=[], mb=[]).analyze(
        _evidence(tmp_path, "lockbit"), tmp_path
    )
    assert any("no results from otx" in f.summary.lower() for f in result.findings)
    assert any("no results from malwarebazaar" in f.summary.lower() for f in result.findings)
    # The source that DID return a hit is not reported as "no results".
    assert not any("no results from ransomware.live" in f.summary.lower() for f in result.findings)


# === per-source provenance + confidence on every hit =======================


def test_hits_carry_per_source_provenance_and_confidence(tmp_path: Path) -> None:
    module = _module(rl=[_victim_hit()], otx=[_pulse_hit()], mb=[_mb_hit()], hit_confidence=0.33)
    result = module.analyze(_evidence(tmp_path, "lockbit"), tmp_path)
    assert result.entities
    for entity in result.entities:
        assert entity.confidence == pytest.approx(0.33)
        assert entity.attributes["sources"], "every entity records which source(s) returned it"
        assert entity.attributes["lead"] is True
    victim = next(e for e in result.entities if e.entity_type is EntityType.VICTIM_ORG)
    assert victim.attributes["sources"] == [_RL]


# === §5 canonical types (and cross-source merge) ===========================


def test_malware_family_from_keyword_is_same_type_and_merges_across_sources(tmp_path: Path) -> None:
    # OTX 'emotet' and MalwareBazaar 'Emotet' are the SAME family: one entity, both sources.
    result = _module(otx=[_pulse_hit(family="emotet")], mb=[_mb_hit(family="Emotet")]).analyze(
        _evidence(tmp_path, "emotet"), tmp_path
    )
    families = [e for e in result.entities if e.entity_type is EntityType.MALWARE_FAMILY]
    assert len(families) == 1, "OTX 'emotet' and MB 'Emotet' normalize to one MalwareFamily"
    assert sorted(families[0].attributes["sources"]) == [_MB, _OTX]
    # It is the identical §5 canonical type the classifier emits — so it correlates.
    assert families[0].entity_type is EntityType.MALWARE_FAMILY


def test_otx_adversary_maps_to_threat_actor(tmp_path: Path) -> None:
    result = _module(otx=[_pulse_hit(actor="LockBit Gang")]).analyze(
        _evidence(tmp_path, "lockbit"), tmp_path
    )
    actors = [e for e in result.entities if e.entity_type is EntityType.THREAT_ACTOR]
    assert [e.value for e in actors] == ["LockBit Gang"]


def test_ransomwarelive_hit_emits_alias_claimed_victimorg(tmp_path: Path) -> None:
    result = _module(rl=[_victim_hit("ACME Corp", "lockbit")]).analyze(
        _evidence(tmp_path, "lockbit"), tmp_path
    )
    edges = [r for r in result.relationships if r.relationship_type is RelationshipType.CLAIMED]
    assert len(edges) == 1
    assert edges[0].source.entity_type is EntityType.ALIAS
    assert edges[0].target.entity_type is EntityType.VICTIM_ORG


# === probabilistic output (R4) =============================================


def test_probabilistic_entity_without_confidence_rejected_by_contract() -> None:
    now = datetime(2024, 1, 1, tzinfo=UTC)
    entity = Entity.model_validate(
        {
            "entity_type": EntityType.MALWARE_FAMILY,
            "value": "lockbit",
            "first_seen": now,
            "last_seen": now,
            "source_module": "analysis.keyword_collection",
        }
    )
    assert entity.confidence is None
    with pytest.raises(ValueError, match="confidence"):
        validate_result(
            "probabilistic", ModuleResult(output_type="probabilistic", entities=[entity])
        )


def test_every_finding_is_probabilistic_with_reasoning(tmp_path: Path) -> None:
    result = _module(rl=[_victim_hit()], otx=[_pulse_hit()], mb=[_mb_hit()]).analyze(
        _evidence(tmp_path, "lockbit"), tmp_path
    )
    assert result.findings
    for finding in result.findings:
        assert finding.output_type == "probabilistic"
        assert finding.confidence is not None
        assert finding.method_description.strip()
        assert finding.limitations.strip()
        assert finding.evidence_id == "EV-KC"
    # Standing discipline: every finding discloses these are leads, and that it is not open-web.
    assert all("lead" in f.limitations.lower() for f in result.findings)
    assert all("open web" in f.limitations.lower() for f in result.findings)
    validate_result("probabilistic", result)


def test_no_artifacts_are_emitted(tmp_path: Path) -> None:
    result = _module(rl=[_victim_hit()]).analyze(_evidence(tmp_path, "lockbit"), tmp_path)
    assert result.artifacts == []


# === source failure surfaced, never swallowed ==============================


def test_source_failure_surfaced_as_error_and_finding_not_swallowed(tmp_path: Path) -> None:
    module = _module(rl=DataSourceError("mirror unreachable"), otx=[_pulse_hit()])
    result = module.analyze(_evidence(tmp_path, "lockbit"), tmp_path)
    assert any("ransomware.live keyword search failed" in e.message.lower() for e in result.errors)
    assert any(
        "ransomware.live could not be searched" in f.summary.lower() for f in result.findings
    )
    # ...and it did NOT lose the OTX result.
    assert any(e.entity_type is EntityType.MALWARE_FAMILY for e in result.entities)


def test_all_sources_failing_still_returns_a_valid_result(tmp_path: Path) -> None:
    module = _module(rl=DataSourceError("rl"), otx=DataSourceError("otx"), mb=DataSourceError("mb"))
    result = module.analyze(_evidence(tmp_path, "lockbit"), tmp_path)
    assert len(result.errors) == 3
    assert result.entities == []
    # The excluded findings and the collection finding are still emitted (visibility holds).
    assert _collection_finding(result)
    validate_result("probabilistic", result)


# === progress callback (Celery-style) ======================================


def test_progress_callback_is_invoked(tmp_path: Path) -> None:
    events: list[tuple[str, int]] = []
    module = _module(rl=[_victim_hit()])
    module.analyze(
        _evidence(tmp_path, "lockbit"), tmp_path, progress=lambda m, p: events.append((m, p))
    )
    assert events and events[-1] == ("merging collection", 100)


# === supports() gating / reference parsing =================================


def test_supports_gates_on_keyword_type(tmp_path: Path) -> None:
    module = _module()
    for good in ("keyword", "keyword-search", "search-term", "free-text", "osint-keyword"):
        assert module.supports(_evidence(tmp_path, "x", evidence_type=good)) is True
    for bad in ("ip", "domain", "file-hash", "wallet", "pcap"):
        assert module.supports(_evidence(tmp_path, "x", evidence_type=bad)) is False


def test_bare_keyword_reference_is_stripped(tmp_path: Path) -> None:
    result = _module(rl=[_victim_hit()]).analyze(_evidence(tmp_path, "  lockbit  "), tmp_path)
    assert "'lockbit'" in _collection_finding(result).summary


def test_json_keyword_reference(tmp_path: Path) -> None:
    result = _module(rl=[_victim_hit()]).analyze(
        _evidence(tmp_path, '{"keyword": "lockbit"}'), tmp_path
    )
    assert "'lockbit'" in _collection_finding(result).summary


def test_empty_reference_raises(tmp_path: Path) -> None:
    with pytest.raises(KeywordReferenceError, match="empty"):
        _module().analyze(_evidence(tmp_path, "   "), tmp_path)


def test_missing_reference_raises(tmp_path: Path) -> None:
    missing = EvidenceView(
        evidence_id="EV-KC",
        sha256="b" * 64,
        copy_path=tmp_path / "nope.txt",
        original_filename="nope.txt",
        evidence_type="keyword",
        size_bytes=0,
    )
    with pytest.raises(KeywordReferenceError, match="missing"):
        _module().analyze(missing, tmp_path)


def test_json_without_keyword_raises(tmp_path: Path) -> None:
    with pytest.raises(KeywordReferenceError, match="names no keyword"):
        _module().analyze(_evidence(tmp_path, '{"foo": "bar"}'), tmp_path)


# === config / conformance / registration ===================================


def test_config_rejects_incoherent() -> None:
    with pytest.raises(ValueError, match="within"):
        KeywordCollectionConfig(hit_confidence=1.5)
    with pytest.raises(ValueError, match=">= 1"):
        KeywordCollectionConfig(max_hits_per_source=0)


def test_module_conformance_and_registration() -> None:
    module = _module()
    assert isinstance(module, ForensicModule)
    assert module.module_id == "analysis.keyword_collection"
    assert module.output_type == "probabilistic"
    registry = ModuleRegistry()
    registry.register(module)
    assert "analysis.keyword_collection" in registry


def test_build_module_and_real_sources(monkeypatch: pytest.MonkeyPatch) -> None:
    for key in ("OTX_API_KEY", "MALWAREBAZAAR_API_KEY", "DARKWEB_CACHE_DIR", "OSINT_CACHE_DIR"):
        monkeypatch.delenv(key, raising=False)
    module = build_module()
    assert module.module_id == "analysis.keyword_collection"
    real = module._build_real_sources()
    assert [s.source_name for s in real] == [_RL, _OTX, _MB]
    assert isinstance(real[0], RansomwareLiveSearch)
    assert isinstance(real[1], OtxPulseSearch)
    assert isinstance(real[2], MalwareBazaarSearch)


# === no open-web / scraping / arbitrary-URL-fetch code path ================


def test_no_open_web_or_scraping_code_path() -> None:
    import modules.analysis.keyword_collection.config as config_mod
    import modules.analysis.keyword_collection.module as module_mod
    import modules.analysis.keyword_collection.sources as sources_mod
    import modules.analysis.keyword_collection.tasks as tasks_mod

    text = "".join(
        Path(m.__file__).read_text(encoding="utf-8")
        for m in (config_mod, module_mod, sources_mod, tasks_mod)
    )
    # No raw networking / scraping library — the module owns NO HTTP client and fetches no
    # arbitrary URL; it only wires the reused keyed backends (JsonHttpClient is the shared,
    # read-only reputation client, which is allowed and not in this list).
    forbidden = (
        "urlopen",
        "urllib.request",
        "http.client",
        "import requests",
        "requests.get",
        "requests.post",
        "BeautifulSoup",
        "bs4",
        "scrapy",
        "selenium",
        "webdriver",
    )
    for token in forbidden:
        assert token not in text, f"open-web/scraping token {token!r} must not appear in the module"
    # And the real fan-out is exactly the three known keyed connectors — no open-web source.
    real = KeywordCollectionModule(KeywordCollectionConfig())._build_real_sources()
    assert {s.source_name for s in real} == {_RL, _OTX, _MB}


# === the three reused search seams (backends mocked) =======================


class _MbHttp:
    def __init__(self, payload):
        self._payload = payload
        self.calls: list[tuple] = []

    def post_form(self, url, fields, extra_headers=None):
        self.calls.append((url, fields, extra_headers))
        return self._payload


def test_malwarebazaar_search_ok_parses_samples() -> None:
    http = _MbHttp(
        {
            "query_status": "ok",
            "data": [
                {"sha256_hash": "a" * 64, "signature": "LockBit"},
                {"sha256_hash": "b" * 64, "signature": "LockBit"},
            ],
        }
    )
    source = MalwareBazaarSource("https://mb-api.abuse.ch/api/v1/", http, "key")  # type: ignore[arg-type]
    result = source.search("lockbit", limit=100)
    assert result.present is True and result.sample_count == 2
    assert result.family == "LockBit"
    assert result.sample_hashes == ("a" * 64, "b" * 64)
    # The signature-search query was used (not a by-hash get_info).
    _url, fields, headers = http.calls[0]
    assert fields == {"query": "get_siginfo", "signature": "lockbit", "limit": "100"}
    assert headers == {"Auth-Key": "key"}


def test_malwarebazaar_search_no_results_is_empty_not_error() -> None:
    http = _MbHttp({"query_status": "no_results"})
    source = MalwareBazaarSource("https://mb-api.abuse.ch/api/v1/", http, "key")  # type: ignore[arg-type]
    result = source.search("definitelynotamalwarefamily")
    assert result.present is False and result.sample_count == 0


def test_malwarebazaar_search_error_status_raises() -> None:
    http = _MbHttp({"query_status": "illegal_signature"})
    source = MalwareBazaarSource("https://mb-api.abuse.ch/api/v1/", http, "key")  # type: ignore[arg-type]
    with pytest.raises(DataSourceError, match="illegal_signature"):
        source.search("lockbit")


class _OtxHttp:
    def __init__(self, status_payload):
        self._status_payload = status_payload
        self.calls: list[tuple] = []

    def get_json_or_status(self, url, *, extra_headers=None, missing_statuses=frozenset()):
        self.calls.append((url, extra_headers, missing_statuses))
        return self._status_payload


def test_otx_search_pulses_parses_results_authenticated() -> None:
    http = _OtxHttp(
        (
            200,
            {
                "results": [
                    {
                        "id": "p1",
                        "name": "LockBit 3.0",
                        "malware_families": ["LockBit"],
                        "tags": ["ransomware"],
                        "adversary": "LockBit Gang",
                        "references": ["https://example/report"],
                    }
                ]
            },
        )
    )
    source = OtxSource("https://otx.alienvault.com/api/v1", http, "otxkey")  # type: ignore[arg-type]
    hits = source.search_pulses("lockbit", limit=50)
    assert len(hits) == 1
    assert hits[0].name == "LockBit 3.0" and hits[0].families == ("LockBit",)
    assert hits[0].adversary == "LockBit Gang" and hits[0].reference_count == 1
    # Authenticated: the X-OTX-API-KEY header was attached to the search request.
    url, headers, _missing = http.calls[0]
    assert headers == {"X-OTX-API-KEY": "otxkey"} and "/search/pulses" in url


def test_otx_search_pulses_404_is_empty() -> None:
    http = _OtxHttp((404, None))
    source = OtxSource("https://otx.alienvault.com/api/v1", http, "otxkey")  # type: ignore[arg-type]
    assert source.search_pulses("nomatch") == ()


def test_otx_search_requires_key() -> None:
    source = OtxSource("https://otx.alienvault.com/api/v1", _OtxHttp((200, {})), None)  # type: ignore[arg-type]
    with pytest.raises(DataSourceError, match="OTX_API_KEY"):
        source.search_pulses("lockbit")


class _FakeFeed:
    def __init__(self, payload):
        self._payload = payload

    def get_json(self, url):
        return self._payload


def test_darkweb_search_victims_filters_by_keyword() -> None:
    payload = [
        {"group_name": "LockBit", "post_title": "ACME Corp", "description": ""},
        {"group_name": "BlackCat", "post_title": "Other Inc", "description": ""},
    ]
    module = DarkwebModule(DarkwebConfig(), feed_client=_FakeFeed(payload))
    claims = module.search_victims("lockbit")
    assert [c.victim for c in claims] == ["ACME Corp"]
    assert claims[0].group == "LockBit"


# === the three adapters map to §5 entities =================================


class _FakeDarkweb:
    def __init__(self, claims):
        self._claims = claims

    def search_victims(self, keyword):
        return list(self._claims)


def test_ransomwarelive_adapter_maps_claim_to_victimorg_alias_claimed() -> None:
    claim = LeakClaim(
        group="LockBit",
        victim="ACME Corp",
        discovered=None,
        published=None,
        description="",
        country="US",
        activity="Manufacturing",
        post_url=None,
        website=None,
        extra_counts=(),
        source_url="https://data.ransomware.live/victims.json",
    )
    adapter = RansomwareLiveSearch(_FakeDarkweb([claim]), max_hits=50)  # type: ignore[arg-type]
    hits = adapter.search("lockbit")
    assert len(hits) == 1
    kinds = {(s.entity_type, s.value) for s in hits[0].entities}
    assert (EntityType.VICTIM_ORG, "ACME Corp") in kinds
    assert (EntityType.ALIAS, "LockBit") in kinds
    assert hits[0].relationships[0].rel_type is RelationshipType.CLAIMED


class _FakeOtx:
    def __init__(self, pulses):
        self._pulses = pulses

    def search_pulses(self, keyword, *, limit=50):
        return tuple(self._pulses)


def test_otx_adapter_maps_pulse_to_family_and_actor() -> None:
    pulse = OtxPulseHit(
        pulse_id="p1", name="LockBit", families=("LockBit",), adversary="LockBit Gang"
    )
    adapter = OtxPulseSearch(_FakeOtx([pulse]), max_hits=50, limit=50)  # type: ignore[arg-type]
    hits = adapter.search("lockbit")
    specs = {(s.entity_type, s.value) for s in hits[0].entities}
    assert (EntityType.MALWARE_FAMILY, "LockBit") in specs
    assert (EntityType.THREAT_ACTOR, "LockBit Gang") in specs


class _FakeMb:
    def __init__(self, result):
        self._result = result

    def search(self, term, *, limit=50):
        return self._result


def test_malwarebazaar_adapter_maps_result_to_malware_family() -> None:
    result = MalwareBazaarSearchResult(
        query="lockbit",
        present=True,
        status="ok",
        family="LockBit",
        sample_count=4,
        sample_hashes=tuple("a" * 64 for _ in range(10)),
    )
    adapter = MalwareBazaarSearch(_FakeMb(result), limit=100)  # type: ignore[arg-type]
    hits = adapter.search("lockbit")
    assert len(hits) == 1
    spec = hits[0].entities[0]
    assert spec.entity_type is EntityType.MALWARE_FAMILY and spec.value == "LockBit"
    assert spec.attributes["sample_count"] == 4
    assert len(spec.attributes["sample_hash_leads"]) == 5  # bounded lead set


def test_malwarebazaar_adapter_empty_result_yields_no_hits() -> None:
    result = MalwareBazaarSearchResult(query="x", present=False, status="no_results")
    adapter = MalwareBazaarSearch(_FakeMb(result), limit=100)  # type: ignore[arg-type]
    assert adapter.search("x") == []


# === Celery task wrapper (progress + count summary) ========================


def test_celery_task_reports_progress_and_returns_counts(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from modules.analysis.keyword_collection import tasks as task_mod

    class _FakeModule:
        def __init__(self, config):
            pass

        def analyze(self, evidence, workdir, progress=None):
            if progress is not None:
                progress("searching", 0)
            return ModuleResult(
                output_type="probabilistic", entities=[], relationships=[], findings=[]
            )

    # Do NOT let the task build real network-backed sources: swap in a fake module.
    monkeypatch.setattr(task_mod, "KeywordCollectionModule", _FakeModule)
    ref = tmp_path / "ref.txt"
    ref.write_text("lockbit", encoding="utf-8")
    summary = task_mod.collect_keyword_task.apply(
        kwargs={
            "evidence_id": "EV-TASK",
            "sha256": "a" * 64,
            "copy_path": str(ref),
            "original_filename": "ref.txt",
            "evidence_type": "keyword",
            "size_bytes": ref.stat().st_size,
        }
    ).get()
    assert summary == {"entities": 0, "relationships": 0, "findings": 0, "artifacts": 0}
