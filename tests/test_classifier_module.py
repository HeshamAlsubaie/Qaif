"""Tests for the malware-classification module (modules.analysis.classifier).

Both threat-intel APIs are mocked for unit tests: fake reputation sources return
normalized :class:`SourceReport` objects, and a fake HTTP client returns queued backend
payloads — so the aggregation logic, the caching, the reference parsing, and the two
backends' response parsing are all exercised without a live lookup. Every claim the task
makes has a test that proves it:

* MalwareBazaar ``query_status="hash_not_found"`` => a "not in corpus" FINDING, not an
  error, not a crash;
* a MalwareBazaar HTTP 200 with a non-``ok`` ``query_status`` is NOT parsed as success;
* a VirusTotal 404 => a "not in VirusTotal" finding, not an error;
* both sources agree on a family => a single MalwareFamily at higher confidence;
* the sources disagree => BOTH families emitted, disagreement stated in limitations;
* no MalwareFamily is emitted without source provenance;
* a probabilistic entity without confidence is rejected by the contract;
* a re-run hits cache and makes zero network calls;
* vendor family naming is recorded as non-standardized (a limitation), not canonicalized.

Integration tests (``@pytest.mark.integration``) hit the real MalwareBazaar and VirusTotal
APIs and are co-located under ``modules/analysis/classifier/tests``; deselected by default.
"""

from __future__ import annotations

import contextlib
import io
import socket
import urllib.error
import urllib.request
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
    normalize_value,
    validate_result,
)
from core.evidence.view import EvidenceView
from modules.analysis.classifier import (
    ClassifierConfig,
    ClassifierModule,
    ClassifierReferenceError,
    MalwareBazaarSource,
    SourceFamily,
    SourceReport,
    VirusTotalSource,
    build_module,
    ipv4_opener,
)
from modules.analysis.classifier.ipv4 import (
    _ipv4_create_connection,
    _IPv4HTTPConnection,
    _IPv4HTTPSHandler,
)
from modules.analysis.classifier.sources import CachingReputationSource
from modules.analysis.crypto.cache import RateLimiter, ResponseCache
from modules.analysis.crypto.errors import DataSourceError, RateLimitedError
from modules.analysis.crypto.http import JsonHttpClient

# A valid (but non-real) SHA-256 hash used across the unit tests.
_HASH = "a" * 64
_MB = "MalwareBazaar"
_VT = "VirusTotal"


# --- fakes -----------------------------------------------------------------


class FakeSource:
    """An injectable ReputationSource returning one report or raising, counting calls."""

    def __init__(
        self,
        source_name: str,
        report: SourceReport | None = None,
        error: Exception | None = None,
    ) -> None:
        self.source_name = source_name
        self._report = report
        self._error = error
        self.calls = 0

    def lookup(self, file_hash: str) -> SourceReport:
        self.calls += 1
        if self._error is not None:
            raise self._error
        assert self._report is not None
        return self._report


class FakeHttp:
    """A JsonHttpClient stand-in returning queued backend payloads and recording calls."""

    def __init__(
        self,
        form_payloads: list[Any] | None = None,
        status_payloads: list[tuple[int, Any]] | None = None,
    ) -> None:
        self._form = list(form_payloads or [])
        self._status = list(status_payloads or [])
        self.form_calls: list[tuple[str, dict[str, str], dict[str, str] | None]] = []
        self.status_calls: list[tuple[str, dict[str, str] | None, frozenset[int]]] = []

    def post_form(
        self, url: str, fields: dict[str, str], extra_headers: dict[str, str] | None = None
    ) -> Any:
        self.form_calls.append((url, fields, extra_headers))
        return self._form.pop(0)

    def get_json_or_status(
        self,
        url: str,
        *,
        extra_headers: dict[str, str] | None = None,
        missing_statuses: frozenset[int] = frozenset(),
    ) -> tuple[int, Any]:
        self.status_calls.append((url, extra_headers, missing_statuses))
        return self._status.pop(0)


# --- report builders -------------------------------------------------------


def _mb_present(families: tuple[str, ...] = ("Emotet",)) -> SourceReport:
    return SourceReport(
        source=_MB,
        present=True,
        status="ok",
        families=tuple(
            SourceFamily(name=n, source=_MB, basis="MalwareBazaar signature (abuse.ch)")
            for n in families
        ),
        metadata={"file_type": "exe", "first_seen": "2020-01-01", "tags": ["emotet"]},
    )


def _mb_absent() -> SourceReport:
    return SourceReport(source=_MB, present=False, status="hash_not_found")


def _vt_present(families: tuple[str, ...] = ("emotet",), malicious: int = 55) -> SourceReport:
    return SourceReport(
        source=_VT,
        present=True,
        status="found",
        families=tuple(
            SourceFamily(
                name=n, source=_VT, basis="VirusTotal vendor consensus (popular_threat_name)"
            )
            for n in families
        ),
        detections={"malicious": malicious, "suspicious": 1, "harmless": 0, "undetected": 10},
        metadata={"suggested_threat_label": "trojan.emotet/gen"},
    )


def _vt_absent() -> SourceReport:
    return SourceReport(source=_VT, present=False, status="not_found")


# --- evidence / module helpers ---------------------------------------------


def _evidence(tmp_path: Path, reference: str, *, evidence_type: str = "file-hash") -> EvidenceView:
    ref = tmp_path / "ref.txt"
    ref.write_text(reference, encoding="utf-8")
    return EvidenceView(
        evidence_id="EV-CL",
        sha256="b" * 64,
        copy_path=ref,
        original_filename="ref.txt",
        evidence_type=evidence_type,
        size_bytes=ref.stat().st_size,
    )


def _module(
    mb: SourceReport | Exception | None,
    vt: SourceReport | Exception | None,
    **cfg: Any,
) -> ClassifierModule:
    def _wrap(name: str, spec: SourceReport | Exception | None) -> FakeSource:
        if isinstance(spec, Exception):
            return FakeSource(name, error=spec)
        return FakeSource(name, report=spec)

    return ClassifierModule(
        ClassifierConfig(**cfg),
        malwarebazaar_source=_wrap(_MB, mb),
        virustotal_source=_wrap(_VT, vt),
    )


def _families(result: ModuleResult) -> list[Entity]:
    return [e for e in result.entities if e.entity_type is EntityType.MALWARE_FAMILY]


def _files(result: ModuleResult) -> list[Entity]:
    return [e for e in result.entities if e.entity_type is EntityType.FILE_HASH]


# --- MalwareBazaar hash_not_found is a finding, not an error ----------------


def test_malwarebazaar_hash_not_found_is_a_finding_not_error(tmp_path: Path) -> None:
    result = _module(_mb_absent(), _vt_absent()).analyze(_evidence(tmp_path, _HASH), tmp_path)
    corpus_miss = [
        f for f in result.findings if "not present in the malwarebazaar corpus" in f.summary.lower()
    ]
    assert corpus_miss, "a hash unknown to MalwareBazaar must be a visible finding"
    assert "record of absence" in corpus_miss[0].summary.lower()
    # A corpus miss is NOT an error and NOT a crash.
    assert not any("malwarebazaar lookup failed" in e.message.lower() for e in result.errors)
    assert corpus_miss[0].output_type == "probabilistic"


def test_malwarebazaar_not_found_yields_no_family(tmp_path: Path) -> None:
    result = _module(_mb_absent(), _vt_absent()).analyze(_evidence(tmp_path, _HASH), tmp_path)
    assert _families(result) == []  # nothing known -> no family invented
    assert len(_files(result)) == 1  # the file entity is still emitted


# --- MalwareBazaar HTTP 200 with a non-ok status is NOT a success -----------


def test_malwarebazaar_non_ok_query_status_not_parsed_as_success() -> None:
    # HTTP 200 (the API always returns 200) but query_status is an error token.
    http = FakeHttp(form_payloads=[{"query_status": "illegal_hash"}])
    source = MalwareBazaarSource("https://mb-api.abuse.ch/api/v1/", http, "key")  # type: ignore[arg-type]
    with pytest.raises(DataSourceError, match="illegal_hash"):
        source.lookup(_HASH)


def test_malwarebazaar_no_api_key_status_surfaces_error() -> None:
    http = FakeHttp(form_payloads=[{"query_status": "no_api_key"}])
    source = MalwareBazaarSource("https://mb-api.abuse.ch/api/v1/", http, None)  # type: ignore[arg-type]
    with pytest.raises(DataSourceError, match="no_api_key"):
        source.lookup(_HASH)


def test_malwarebazaar_ok_without_record_raises() -> None:
    http = FakeHttp(form_payloads=[{"query_status": "ok", "data": []}])
    source = MalwareBazaarSource("https://mb-api.abuse.ch/api/v1/", http, "key")  # type: ignore[arg-type]
    with pytest.raises(DataSourceError, match="no sample record"):
        source.lookup(_HASH)


def test_malwarebazaar_ok_parses_signature_and_metadata() -> None:
    http = FakeHttp(
        form_payloads=[
            {
                "query_status": "ok",
                "data": [
                    {
                        "sha256_hash": _HASH,
                        "signature": "Emotet",
                        "file_type": "exe",
                        "first_seen": "2020-05-01 00:00:00",
                        "tags": ["emotet", "banker"],
                        "vendor_intel": {"ANY.RUN": {}, "Triage": {}},
                    }
                ],
            }
        ]
    )
    source = MalwareBazaarSource("https://mb-api.abuse.ch/api/v1/", http, "key")  # type: ignore[arg-type]
    report = source.lookup(_HASH)
    assert report.present is True and report.status == "ok"
    assert [f.name for f in report.families] == ["Emotet"]
    assert report.families[0].source == _MB and "signature" in report.families[0].basis
    assert report.metadata is not None
    assert report.metadata["file_type"] == "exe"
    assert report.metadata["vendor_intel_sources"] == ["ANY.RUN", "Triage"]
    # The request branched on the body, sent get_info, and carried the Auth-Key header.
    url, fields, headers = http.form_calls[0]
    assert fields == {"query": "get_info", "hash": _HASH}
    assert headers == {"Auth-Key": "key"}


def test_malwarebazaar_hash_not_found_source_level() -> None:
    http = FakeHttp(form_payloads=[{"query_status": "hash_not_found", "data": []}])
    source = MalwareBazaarSource("https://mb-api.abuse.ch/api/v1/", http, "key")  # type: ignore[arg-type]
    report = source.lookup(_HASH)
    assert report.present is False and report.status == "hash_not_found"
    assert report.families == ()


# --- VirusTotal 404 is a finding, not an error ------------------------------


def test_virustotal_404_is_a_finding_not_error(tmp_path: Path) -> None:
    result = _module(_mb_present(), _vt_absent()).analyze(_evidence(tmp_path, _HASH), tmp_path)
    vt_miss = [f for f in result.findings if "not present in virustotal" in f.summary.lower()]
    assert vt_miss, "a hash unknown to VirusTotal must be a visible finding"
    assert "http 404" in vt_miss[0].summary.lower()
    assert not any("virustotal lookup failed" in e.message.lower() for e in result.errors)


def test_virustotal_present_but_no_family_or_stats() -> None:
    # A VT record that exists but carries no threat classification and no stats: present with
    # empty families and empty detections (never a crash, never an invented family).
    http = FakeHttp(status_payloads=[(200, {"data": {"attributes": {}}})])
    source = VirusTotalSource("https://www.virustotal.com/api/v3", http, "key")  # type: ignore[arg-type]
    report = source.lookup(_HASH)
    assert report.present is True and report.families == () and report.detections == {}


def test_virustotal_404_source_level() -> None:
    http = FakeHttp(status_payloads=[(404, {"error": {"code": "NotFoundError"}})])
    source = VirusTotalSource("https://www.virustotal.com/api/v3", http, "key")  # type: ignore[arg-type]
    report = source.lookup(_HASH)
    assert report.present is False and report.status == "not_found"
    # The 404 was declared as a "missing" status and the x-apikey header was sent.
    url, headers, missing = http.status_calls[0]
    assert headers == {"x-apikey": "key"} and 404 in missing  # pragma: allowlist secret


def test_virustotal_parses_stats_and_families() -> None:
    http = FakeHttp(
        status_payloads=[
            (
                200,
                {
                    "data": {
                        "attributes": {
                            "last_analysis_stats": {
                                "malicious": 60,
                                "suspicious": 2,
                                "harmless": 0,
                                "undetected": 5,
                            },
                            "popular_threat_classification": {
                                "suggested_threat_label": "trojan.emotet/gen",
                                "popular_threat_name": [
                                    {"count": 30, "value": "emotet"},
                                    {"count": 10, "value": "geodo"},
                                ],
                            },
                        }
                    }
                },
            )
        ]
    )
    source = VirusTotalSource("https://www.virustotal.com/api/v3", http, "key")  # type: ignore[arg-type]
    report = source.lookup(_HASH)
    assert report.present is True
    assert report.detections == {"malicious": 60, "suspicious": 2, "harmless": 0, "undetected": 5}
    assert [f.name for f in report.families] == ["emotet", "geodo"]
    assert all(f.source == _VT for f in report.families)


def test_virustotal_falls_back_to_suggested_label_when_no_threat_name() -> None:
    http = FakeHttp(
        status_payloads=[
            (
                200,
                {
                    "data": {
                        "attributes": {
                            "last_analysis_stats": {"malicious": 5},
                            "popular_threat_classification": {
                                "suggested_threat_label": "ransomware.wannacry/x"
                            },
                        }
                    }
                },
            )
        ]
    )
    source = VirusTotalSource("https://www.virustotal.com/api/v3", http, "key")  # type: ignore[arg-type]
    report = source.lookup(_HASH)
    assert [f.name for f in report.families] == ["ransomware.wannacry/x"]
    assert "suggested_threat_label" in report.families[0].basis


def test_virustotal_requires_key() -> None:
    source = VirusTotalSource("https://www.virustotal.com/api/v3", FakeHttp(), None)  # type: ignore[arg-type]
    with pytest.raises(DataSourceError, match="VIRUSTOTAL_API_KEY"):
        source.lookup(_HASH)


def test_virustotal_bad_shape_raises() -> None:
    http = FakeHttp(status_payloads=[(200, {"data": {}})])
    source = VirusTotalSource("https://www.virustotal.com/api/v3", http, "key")  # type: ignore[arg-type]
    with pytest.raises(DataSourceError, match="unexpected VirusTotal"):
        source.lookup(_HASH)


# --- agreement / disagreement scoring --------------------------------------


def test_sources_agree_single_family_higher_confidence(tmp_path: Path) -> None:
    module = _module(
        _mb_present(("Emotet",)),
        _vt_present(("emotet",)),
        agreement_confidence=0.9,
        single_source_confidence=0.5,
        disagreement_confidence=0.4,
    )
    result = module.analyze(_evidence(tmp_path, _HASH), tmp_path)
    families = _families(result)
    assert len(families) == 1, "MalwareBazaar 'Emotet' and VT 'emotet' normalize to one family"
    assert families[0].confidence == pytest.approx(0.9)
    assert families[0].attributes["agreement"] == "both-sources"
    assert sorted(families[0].attributes["assigned_by"]) == [_MB, _VT]
    agree = [f for f in result.findings if "agree" in f.summary.lower()]
    assert agree and agree[0].confidence == pytest.approx(0.9)
    # The CLASSIFIED_AS edge inherits the family confidence.
    edges = [
        r for r in result.relationships if r.relationship_type is RelationshipType.CLASSIFIED_AS
    ]
    assert len(edges) == 1 and edges[0].confidence == pytest.approx(0.9)


def test_sources_disagree_both_families_emitted_and_noted(tmp_path: Path) -> None:
    module = _module(
        _mb_present(("Emotet",)),
        _vt_present(("Trickbot",)),
        agreement_confidence=0.9,
        single_source_confidence=0.5,
        disagreement_confidence=0.3,
    )
    result = module.analyze(_evidence(tmp_path, _HASH), tmp_path)
    families = {e.value for e in _families(result)}
    assert families == {"Emotet", "Trickbot"}, "both disagreeing families must be recorded"
    for entity in _families(result):
        assert entity.confidence == pytest.approx(0.3)
        assert entity.attributes["agreement"] == "disagreement"
    disagreement = [f for f in result.findings if "disagree" in f.summary.lower()]
    assert disagreement, "a disagreement must be surfaced as a finding"
    # The disagreement is stated in the finding's limitations, with BOTH labels.
    assert "Disagreement:" in disagreement[0].limitations
    assert "Emotet" in disagreement[0].limitations and "Trickbot" in disagreement[0].limitations


def test_single_source_family_gets_single_source_confidence(tmp_path: Path) -> None:
    # Only MalwareBazaar names a family; VirusTotal has no family (present, but no consensus).
    vt = SourceReport(
        source=_VT, present=True, status="found", families=(), detections={"malicious": 3}
    )
    module = _module(
        _mb_present(("Emotet",)),
        vt,
        agreement_confidence=0.9,
        single_source_confidence=0.55,
        disagreement_confidence=0.3,
    )
    result = module.analyze(_evidence(tmp_path, _HASH), tmp_path)
    families = _families(result)
    assert len(families) == 1
    assert families[0].confidence == pytest.approx(0.55)
    assert families[0].attributes["agreement"] == "single-source"
    # A single family named by one source is NOT a disagreement (the other named nothing).
    assert not any("disagree" in f.summary.lower() for f in result.findings)


def test_agreement_is_case_insensitive_but_labels_are_verbatim(tmp_path: Path) -> None:
    module = _module(_mb_present(("Emotet",)), _vt_present(("EMOTET",)))
    result = module.analyze(_evidence(tmp_path, _HASH), tmp_path)
    families = _families(result)
    assert len(families) == 1  # agreement despite case difference
    # Both literal labels are retained verbatim in provenance (never canonicalized).
    labels = {sl["label"] for sl in families[0].attributes["source_labels"]}
    assert labels == {"Emotet", "EMOTET"}


# --- provenance: no family without a source --------------------------------


def test_no_malware_family_without_source_provenance(tmp_path: Path) -> None:
    module = _module(_mb_present(("Emotet",)), _vt_present(("Trickbot",)))
    result = module.analyze(_evidence(tmp_path, _HASH), tmp_path)
    assert _families(result)
    for entity in _families(result):
        assert entity.attributes["assigned_by"], "every family names its source(s)"
        labels = entity.attributes["source_labels"]
        assert labels and all(sl["source"] and sl["basis"] for sl in labels)


# --- probabilistic output (R4) ---------------------------------------------


def test_everything_carries_confidence(tmp_path: Path) -> None:
    result = _module(_mb_present(), _vt_present()).analyze(_evidence(tmp_path, _HASH), tmp_path)
    assert result.entities and result.relationships
    assert all(e.confidence is not None for e in result.entities)
    assert all(r.confidence is not None for r in result.relationships)
    validate_result("probabilistic", result)  # passes


def test_probabilistic_entity_without_confidence_rejected_by_contract() -> None:
    now = datetime(2024, 1, 1, tzinfo=UTC)
    entity = Entity.model_validate(
        {
            "entity_type": EntityType.MALWARE_FAMILY,
            "value": "Emotet",
            "first_seen": now,
            "last_seen": now,
            "source_module": "analysis.classifier",
        }
    )
    assert entity.confidence is None
    with pytest.raises(ValueError, match="confidence"):
        validate_result(
            "probabilistic", ModuleResult(output_type="probabilistic", entities=[entity])
        )


def test_every_finding_is_probabilistic_with_reasoning(tmp_path: Path) -> None:
    result = _module(_mb_present(), _vt_present()).analyze(_evidence(tmp_path, _HASH), tmp_path)
    assert result.findings
    for finding in result.findings:
        assert finding.output_type == "probabilistic"
        assert finding.confidence is not None
        assert finding.method_description.strip()
        assert finding.limitations.strip()
        assert finding.evidence_id == "EV-CL"
    assert "not confirmed evidence" in result.findings[0].summary.lower()


def test_family_naming_not_standardized_is_a_limitation(tmp_path: Path) -> None:
    result = _module(_mb_present(), _vt_present()).analyze(_evidence(tmp_path, _HASH), tmp_path)
    assert all("not standardized" in f.limitations.lower() for f in result.findings)
    # And the module discloses it trains no model.
    assert all("trains no model" in f.limitations.lower() for f in result.findings)


def test_no_artifacts_are_emitted(tmp_path: Path) -> None:
    result = _module(_mb_present(), _vt_present()).analyze(_evidence(tmp_path, _HASH), tmp_path)
    assert result.artifacts == []


# --- the file entity --------------------------------------------------------


def test_file_entity_keyed_by_hash_with_provenance(tmp_path: Path) -> None:
    result = _module(_mb_present(), _vt_present(malicious=42)).analyze(
        _evidence(tmp_path, _HASH), tmp_path
    )
    files = _files(result)
    assert len(files) == 1
    file_entity = files[0]
    assert file_entity.value == _HASH
    assert file_entity.normalized_value == normalize_value(EntityType.FILE_HASH, _HASH)
    assert file_entity.attributes["hash_algorithm"] == "sha256"
    assert sorted(file_entity.attributes["present_in"]) == [_MB, _VT]
    assert file_entity.attributes["virustotal_detections"]["malicious"] == 42
    assert "malwarebazaar" in file_entity.attributes
    # Every CLASSIFIED_AS edge starts at the file entity.
    for edge in result.relationships:
        assert edge.source.entity_type is EntityType.FILE_HASH


def test_uppercase_hash_is_normalized_lowercase(tmp_path: Path) -> None:
    result = _module(_mb_absent(), _vt_absent()).analyze(_evidence(tmp_path, "A" * 64), tmp_path)
    assert _files(result)[0].value == "a" * 64


# --- sample evidence uses the ingest hash without opening the binary --------


def test_sample_evidence_uses_ingest_sha256_without_opening_file(tmp_path: Path) -> None:
    # A sample-type evidence whose copy_path does NOT exist: the module must use the
    # ingest SHA-256 (R2) and never open the binary (R1), so analysis still succeeds.
    sample = EvidenceView(
        evidence_id="EV-SAMPLE",
        sha256="c" * 64,
        copy_path=tmp_path / "does-not-exist.bin",
        original_filename="sample.bin",
        evidence_type="malware-sample",
        size_bytes=1234,
    )
    result = _module(_mb_present(), _vt_present()).analyze(sample, tmp_path)
    assert _files(result)[0].value == "c" * 64


# --- source failure is surfaced, never swallowed ---------------------------


def test_source_failure_surfaced_as_error_and_finding_not_swallowed(tmp_path: Path) -> None:
    module = _module(DataSourceError("backend down"), _vt_present(("emotet",)))
    result = module.analyze(_evidence(tmp_path, _HASH), tmp_path)
    # The MalwareBazaar failure is a visible ModuleError AND a finding...
    assert any("malwarebazaar lookup failed" in e.message.lower() for e in result.errors)
    assert any("malwarebazaar could not be consulted" in f.summary.lower() for f in result.findings)
    # ...and it did NOT lose the VirusTotal result.
    assert any(e.value == "emotet" for e in _families(result))


def test_both_sources_failing_still_returns_a_valid_result(tmp_path: Path) -> None:
    module = _module(DataSourceError("mb down"), RateLimitedError("vt throttled"))
    result = module.analyze(_evidence(tmp_path, _HASH), tmp_path)
    assert len(result.errors) == 2
    assert _families(result) == [] and len(_files(result)) == 1
    validate_result("probabilistic", result)


# --- caching: a re-run makes zero network calls ----------------------------


def test_rerun_hits_cache_and_makes_zero_network_calls(tmp_path: Path) -> None:
    inner = FakeSource(_VT, report=_vt_present())
    cached = CachingReputationSource(inner, ResponseCache(tmp_path / "cache", ttl_seconds=3600))
    first = cached.lookup(_HASH)
    second = cached.lookup(_HASH)
    assert inner.calls == 1  # the re-run added ZERO backend calls
    assert first.families == second.families and second.families[0].source == _VT


def test_caching_source_caches_absent_answer(tmp_path: Path) -> None:
    inner = FakeSource(_MB, report=_mb_absent())
    cached = CachingReputationSource(inner, ResponseCache(tmp_path / "cache", ttl_seconds=3600))
    assert cached.lookup(_HASH).present is False
    assert cached.lookup(_HASH).present is False  # served from cache
    assert inner.calls == 1  # a "not present" answer is not re-queried


# --- reference parsing / gating / conformance ------------------------------


def test_json_reference_with_hash_field(tmp_path: Path) -> None:
    result = _module(_mb_present(), _vt_present()).analyze(
        _evidence(tmp_path, f'{{"hash": "{_HASH}"}}'), tmp_path
    )
    assert _files(result)[0].value == _HASH


def test_bare_hash_reference(tmp_path: Path) -> None:
    result = _module(_mb_present(), _vt_present()).analyze(
        _evidence(tmp_path, f"  {_HASH}  "), tmp_path
    )
    assert _files(result)[0].value == _HASH


def test_json_string_reference(tmp_path: Path) -> None:
    # A reference file that is a bare JSON string (not an object) still resolves.
    result = _module(_mb_absent(), _vt_absent()).analyze(
        _evidence(tmp_path, f'"{_HASH}"'), tmp_path
    )
    assert _files(result)[0].value == _HASH


def test_md5_and_sha1_references_are_accepted(tmp_path: Path) -> None:
    md5 = "d" * 32
    sha1 = "e" * 40
    r1 = _module(_mb_absent(), _vt_absent()).analyze(_evidence(tmp_path, md5), tmp_path)
    assert _files(r1)[0].attributes["hash_algorithm"] == "md5"
    r2 = _module(_mb_absent(), _vt_absent()).analyze(_evidence(tmp_path, sha1), tmp_path)
    assert _files(r2)[0].attributes["hash_algorithm"] == "sha1"


def test_invalid_hash_is_rejected(tmp_path: Path) -> None:
    module = _module(_mb_present(), _vt_present())
    with pytest.raises(ClassifierReferenceError, match="not a valid"):
        module.analyze(_evidence(tmp_path, "not-a-hash"), tmp_path)


def test_empty_or_missing_reference_raises(tmp_path: Path) -> None:
    module = _module(_mb_present(), _vt_present())
    with pytest.raises(ClassifierReferenceError, match="empty"):
        module.analyze(_evidence(tmp_path, "   "), tmp_path)
    missing = EvidenceView(
        evidence_id="EV-CL",
        sha256="b" * 64,
        copy_path=tmp_path / "nope.txt",
        original_filename="nope.txt",
        evidence_type="file-hash",
        size_bytes=0,
    )
    with pytest.raises(ClassifierReferenceError, match="missing"):
        module.analyze(missing, tmp_path)


def test_json_without_hash_is_rejected(tmp_path: Path) -> None:
    module = _module(_mb_present(), _vt_present())
    with pytest.raises(ClassifierReferenceError, match="names no hash"):
        module.analyze(_evidence(tmp_path, '{"foo": "bar"}'), tmp_path)


def test_supports_gates_on_hash_or_sample_type(tmp_path: Path) -> None:
    module = _module(_mb_present(), _vt_present())
    for good in ("file-hash", "hash", "sha256", "malware-sample", "sample", "file"):
        assert module.supports(_evidence(tmp_path, _HASH, evidence_type=good)) is True
    for bad in ("pcap", "crypto", "contract", "memory-image"):
        assert module.supports(_evidence(tmp_path, _HASH, evidence_type=bad)) is False


def test_config_rejects_incoherent_confidence() -> None:
    with pytest.raises(ValueError, match="within"):
        ClassifierConfig(agreement_confidence=1.5)
    with pytest.raises(ValueError, match="single_source_confidence"):
        ClassifierConfig(agreement_confidence=0.4, single_source_confidence=0.9)
    with pytest.raises(ValueError, match="disagreement_confidence"):
        ClassifierConfig(single_source_confidence=0.3, disagreement_confidence=0.6)


def test_virustotal_rate_interval_enforces_four_per_minute() -> None:
    fast = ClassifierConfig(virustotal_min_interval_seconds=0.01)
    assert fast.virustotal_rate_interval() >= 15.0  # <= 4 calls/minute
    slow = ClassifierConfig(virustotal_min_interval_seconds=30.0)
    assert slow.virustotal_rate_interval() == 30.0


def test_module_conformance_and_registration() -> None:
    module = _module(_mb_present(), _vt_present())
    assert isinstance(module, ForensicModule)
    assert module.module_id == "analysis.classifier"
    assert module.output_type == "probabilistic"
    registry = ModuleRegistry()
    registry.register(module)
    assert "analysis.classifier" in registry


def test_build_module_factory(monkeypatch: pytest.MonkeyPatch) -> None:
    for key in ("VIRUSTOTAL_API_KEY", "MALWAREBAZAAR_API_KEY", "CLASSIFIER_CACHE_DIR"):
        monkeypatch.delenv(key, raising=False)
    module = build_module()
    assert module.module_id == "analysis.classifier"
    assert module.output_type == "probabilistic"


def test_config_from_env(monkeypatch: pytest.MonkeyPatch) -> None:
    for key in ("VIRUSTOTAL_API_KEY", "MALWAREBAZAAR_API_KEY", "CLASSIFIER_CACHE_DIR"):
        monkeypatch.delenv(key, raising=False)
    monkeypatch.setenv("VIRUSTOTAL_API_KEY", "vtkey")  # pragma: allowlist secret
    monkeypatch.setenv("MALWAREBAZAAR_API_KEY", "mbkey")  # pragma: allowlist secret
    monkeypatch.setenv("CLASSIFIER_AGREEMENT_CONFIDENCE", "0.77")
    config = ClassifierConfig.from_env()
    assert config.virustotal_api_key == "vtkey"  # pragma: allowlist secret
    assert config.malwarebazaar_api_key == "mbkey"  # pragma: allowlist secret
    assert config.agreement_confidence == pytest.approx(0.77)


def test_relationship_type_has_classified_as() -> None:
    # The contract enum gained CLASSIFIED_AS (contracts-code change, flagged in the report).
    assert RelationshipType.CLASSIFIED_AS.value == "CLASSIFIED_AS"


# --- shared HTTP client: the new reputation-API capabilities ----------------


def _http_with_opener(open_fn: Any, *, max_retries: int = 3) -> JsonHttpClient:
    client = JsonHttpClient(5.0, RateLimiter(0.0, sleep=lambda _s: None), max_retries=max_retries)
    client._opener.open = open_fn  # type: ignore[method-assign]
    return client


def test_post_form_urlencodes_body_and_carries_headers() -> None:
    seen: dict[str, Any] = {}

    @contextlib.contextmanager
    def capture(request: Any, timeout: float) -> Any:
        seen["data"] = request.data
        seen["ct"] = request.get_header("Content-type")
        seen["auth"] = request.get_header("Auth-key")
        yield io.BytesIO(b'{"query_status": "ok"}')

    client = _http_with_opener(capture)
    assert client.post_form(
        "https://mb.example/api", {"query": "get_info", "hash": _HASH}, {"Auth-Key": "k"}
    ) == {"query_status": "ok"}
    assert seen["data"] == b"query=get_info&hash=" + (b"a" * 64)
    assert seen["ct"] == "application/x-www-form-urlencoded"
    assert seen["auth"] == "k"


def test_get_json_or_status_returns_status_and_payload() -> None:
    @contextlib.contextmanager
    def ok(request: Any, timeout: float) -> Any:
        assert request.get_header("X-apikey") == "vt"
        yield io.BytesIO(b'{"data": {"attributes": {}}}')

    client = _http_with_opener(ok)
    status, payload = client.get_json_or_status(
        "https://vt.example/files/x",
        extra_headers={"x-apikey": "vt"},  # pragma: allowlist secret
    )
    assert status == 200 and payload == {"data": {"attributes": {}}}


def test_get_json_or_status_returns_missing_status_as_data() -> None:
    body = io.BytesIO(b'{"error": {"code": "NotFoundError"}}')

    @contextlib.contextmanager
    def not_found(request: Any, timeout: float) -> Any:
        raise urllib.error.HTTPError(request.full_url, 404, "Not Found", {}, body)  # type: ignore[arg-type]
        yield  # pragma: no cover

    client = _http_with_opener(not_found)
    status, payload = client.get_json_or_status(
        "https://vt.example/files/x", missing_statuses=frozenset({404})
    )
    assert status == 404 and payload == {"error": {"code": "NotFoundError"}}


def test_get_json_or_status_empty_body_is_none() -> None:
    @contextlib.contextmanager
    def not_found(request: Any, timeout: float) -> Any:
        raise urllib.error.HTTPError(request.full_url, 404, "Not Found", {}, None)  # type: ignore[arg-type]
        yield  # pragma: no cover

    client = _http_with_opener(not_found)
    status, payload = client.get_json_or_status(
        "https://vt.example/files/x", missing_statuses=frozenset({404})
    )
    assert status == 404 and payload is None


def test_get_json_or_status_raises_on_unlisted_status() -> None:
    @contextlib.contextmanager
    def unauthorized(request: Any, timeout: float) -> Any:
        raise urllib.error.HTTPError(request.full_url, 401, "Unauthorized", {}, None)  # type: ignore[arg-type]
        yield  # pragma: no cover

    client = _http_with_opener(unauthorized)
    with pytest.raises(DataSourceError, match="HTTP 401"):
        client.get_json_or_status("https://vt.example/files/x", missing_statuses=frozenset({404}))


# --- IPv4 pinning for the reputation sources (§14) --------------------------


def test_ipv4_opener_installs_ipv4_pinned_handlers() -> None:
    opener = ipv4_opener()
    assert isinstance(opener, urllib.request.OpenerDirector)
    # The IPv4-pinned HTTPS handler replaces the stock one (build_opener drops the default
    # when a subclass is supplied), so every HTTPS request resolves over IPv4.
    assert any(isinstance(h, _IPv4HTTPSHandler) for h in opener.handlers)


class _FakeSocket:
    def __init__(self, connect_error: OSError | None = None) -> None:
        self.timeout: float | None = None
        self.connected: object = None
        self.closed = False
        self._connect_error = connect_error
        self.sockopts: list[tuple[int, int, int]] = []

    def settimeout(self, value: float | None) -> None:
        self.timeout = value

    def connect(self, sockaddr: object) -> None:
        if self._connect_error is not None:
            raise self._connect_error
        self.connected = sockaddr

    def setsockopt(self, level: int, optname: int, value: int) -> None:
        self.sockopts.append((level, optname, value))

    def close(self) -> None:
        self.closed = True


def test_ipv4_create_connection_requests_af_inet_only(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: dict[str, Any] = {}

    def fake_getaddrinfo(host: str, port: int, family: int, socktype: int) -> list[Any]:
        calls["family"] = family
        # One IPv4 result, as getaddrinfo(AF_INET, ...) would return.
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("1.2.3.4", port))]

    made = _FakeSocket()

    def fake_socket(family: int, socktype: int, proto: int) -> _FakeSocket:
        calls["socket_family"] = family
        return made

    monkeypatch.setattr(socket, "getaddrinfo", fake_getaddrinfo)
    monkeypatch.setattr(socket, "socket", fake_socket)

    sock = _ipv4_create_connection(("mb-api.abuse.ch", 443), 5.0)
    # getaddrinfo was asked for AF_INET (IPv4) explicitly — never the hanging AAAA path.
    assert calls["family"] == socket.AF_INET
    assert calls["socket_family"] == socket.AF_INET
    assert sock is made
    assert made.timeout == 5.0
    assert made.connected == ("1.2.3.4", 443)


def test_ipv4_create_connection_raises_when_no_ipv4(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(socket, "getaddrinfo", lambda *a, **k: [])
    with pytest.raises(OSError, match="no IPv4 address"):
        _ipv4_create_connection(("nowhere.invalid", 443), 5.0)


def test_ipv4_create_connection_propagates_connect_failure(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def fake_getaddrinfo(host: str, port: int, family: int, socktype: int) -> list[Any]:
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("1.2.3.4", port))]

    failing = _FakeSocket(connect_error=OSError("refused"))
    monkeypatch.setattr(socket, "getaddrinfo", fake_getaddrinfo)
    monkeypatch.setattr(socket, "socket", lambda *a: failing)
    with pytest.raises(OSError, match="refused"):
        _ipv4_create_connection(("mb-api.abuse.ch", 443), 5.0)
    assert failing.closed  # a failed socket is closed, never leaked


def test_ipv4_http_connection_connect_pins_ipv4(monkeypatch: pytest.MonkeyPatch) -> None:
    # The connect() override swaps in the IPv4 create_connection, then delegates to the stock
    # HTTPConnection.connect() — so the resulting socket is the IPv4 one (no TLS on plain HTTP).
    made = _FakeSocket()

    def fake_getaddrinfo(host: str, port: int, family: int, socktype: int) -> list[Any]:
        assert family == socket.AF_INET
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("1.2.3.4", port))]

    monkeypatch.setattr(socket, "getaddrinfo", fake_getaddrinfo)
    monkeypatch.setattr(socket, "socket", lambda *a: made)

    conn = _IPv4HTTPConnection("mb-api.abuse.ch", 443)
    conn.connect()
    assert conn.sock is made
    assert made.connected == ("1.2.3.4", 443)
