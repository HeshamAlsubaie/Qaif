"""Real-API integration tests for the classifier module, co-located under the module.

These are deliberately co-located so ``pytest modules/analysis/classifier -m integration``
collects and runs them (the module-scoped command), while ``pytest -m integration`` still
collects them globally via ``testpaths`` in ``pyproject.toml``. Each makes REAL calls to the
live abuse.ch MalwareBazaar and/or VirusTotal APIs and is deselected by default
(``-m 'not integration'``), so a normal ``make test`` run never touches the network.

They skip (never fail) when the required API key is absent or the source is unreachable /
throttled — so a checkout without secrets (or a sandbox with blocked egress) stays green,
while a run with real keys and open egress exercises the live contract.

Hashes used:
* the EICAR test-file SHA-256 — a public, universally-known value present in VirusTotal —
  for the VT "returns stats" assertion;
* ``CLASSIFIER_IT_SAMPLE_HASH`` (env) — a PUBLIC malware hash the investigator knows is in
  BOTH corpora — for the both-sources "MalwareBazaar returns ok + VT returns stats" test.
  Left unset, that test skips (MalwareBazaar hosts real malware only, so no hardcoded
  default is guaranteed to be in its corpus);
* an all-zeros SHA-256 — a synthetic value in neither corpus — for the not-found paths.
"""

from __future__ import annotations

import os
import urllib.error
from pathlib import Path

import pytest

from core.contracts import EntityType, RelationshipType
from core.evidence.view import EvidenceView
from modules.analysis.classifier import (
    ClassifierConfig,
    ClassifierModule,
    VirusTotalSource,
)
from modules.analysis.crypto.errors import DataSourceError, RateLimitedError
from modules.analysis.crypto.http import JsonHttpClient, RateLimiter

_UNREACHABLE = (urllib.error.URLError, OSError, DataSourceError)

# The EICAR antivirus test file's SHA-256 (public knowledge, not a secret — R7).
_EICAR_SHA256 = (
    "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"  # pragma: allowlist secret
)
# A synthetic hash present in neither corpus (all zeros is not a real file's digest).
_NONEXISTENT_SHA256 = "0" * 64


def _wire_reference(tmp_path: Path, file_hash: str) -> EvidenceView:
    ref = tmp_path / "ref.txt"
    ref.write_text(f'{{"hash": "{file_hash}"}}', encoding="utf-8")
    return EvidenceView(
        evidence_id="EV-IT-CL",
        sha256="a" * 64,
        copy_path=ref,
        original_filename="ref.txt",
        evidence_type="file-hash",
        size_bytes=ref.stat().st_size,
    )


def _module(tmp_path: Path, *, vt_key: str | None, mb_key: str | None) -> ClassifierModule:
    config = ClassifierConfig(
        virustotal_api_key=vt_key,
        malwarebazaar_api_key=mb_key,
        cache_dir=tmp_path / "cache",
    )
    return ClassifierModule(config)


def _skip_if_source_errored(result: object) -> None:
    """Skip (never fail) when a live source could not be reached or was throttled."""
    errors = getattr(result, "errors", [])
    if errors:
        pytest.skip(f"a live source was unreachable/throttled: {[e.message for e in errors]}")


@pytest.mark.integration
def test_integration_eicar_virustotal(tmp_path: Path) -> None:
    """A real, universally-known public hash (EICAR): VirusTotal returns detection stats."""
    key = os.environ.get("VIRUSTOTAL_API_KEY")
    if not key:
        pytest.skip("set VIRUSTOTAL_API_KEY (a free public key) to run the live VirusTotal test")
    config = ClassifierConfig(virustotal_api_key=key)
    http = JsonHttpClient(config.timeout_seconds, RateLimiter(config.virustotal_rate_interval()))
    source = VirusTotalSource(config.virustotal_url, http, key)
    try:
        report = source.lookup(_EICAR_SHA256)
    except _UNREACHABLE as exc:
        pytest.skip(f"virustotal unreachable/unauthorized: {exc}")
    assert report.present is True, "EICAR must be present in VirusTotal"
    assert report.detections and report.detections.get("malicious", 0) >= 0
    print(  # noqa: T201 — surfaces the live stats in `pytest -rP`
        f"\n[live VirusTotal] eicar={_EICAR_SHA256} present detections={report.detections} "
        f"families={[f.name for f in report.families]}"
    )


@pytest.mark.integration
def test_integration_known_sample_both_sources(tmp_path: Path) -> None:
    """A PUBLIC hash known to BOTH sources: MalwareBazaar get_info 'ok' and VirusTotal stats."""
    vt_key = os.environ.get("VIRUSTOTAL_API_KEY")
    mb_key = os.environ.get("MALWAREBAZAAR_API_KEY")
    sample = os.environ.get("CLASSIFIER_IT_SAMPLE_HASH")
    if not (vt_key and mb_key and sample):
        pytest.skip(
            "set VIRUSTOTAL_API_KEY, MALWAREBAZAAR_API_KEY and CLASSIFIER_IT_SAMPLE_HASH "
            "(a public hash known to both corpora) to run the live both-sources test"
        )
    module = _module(tmp_path, vt_key=vt_key, mb_key=mb_key)
    result = module.analyze(_wire_reference(tmp_path, sample), tmp_path)
    _skip_if_source_errored(result)
    file_entity = next(e for e in result.entities if e.entity_type is EntityType.FILE_HASH)
    assert sorted(file_entity.attributes["present_in"]) == ["MalwareBazaar", "VirusTotal"], (
        "the sample must be present in BOTH corpora"
    )
    assert any("present in the malwarebazaar corpus" in f.summary.lower() for f in result.findings)
    assert any("present in virustotal" in f.summary.lower() for f in result.findings)
    families = [e for e in result.entities if e.entity_type is EntityType.MALWARE_FAMILY]
    print(  # noqa: T201
        f"\n[live both sources] hash={sample} families="
        f"{[(e.value, e.attributes['assigned_by']) for e in families]}"
    )
    assert all(r.relationship_type is RelationshipType.CLASSIFIED_AS for r in result.relationships)
    assert all(f.output_type == "probabilistic" for f in result.findings)


@pytest.mark.integration
def test_integration_nonexistent_hash_both_not_found(tmp_path: Path) -> None:
    """A synthetic hash in neither corpus: the MalwareBazaar and VirusTotal miss paths fire live."""
    vt_key = os.environ.get("VIRUSTOTAL_API_KEY")
    mb_key = os.environ.get("MALWAREBAZAAR_API_KEY")
    if not (vt_key and mb_key):
        pytest.skip(
            "set VIRUSTOTAL_API_KEY and MALWAREBAZAAR_API_KEY to run the live not-found test"
        )
    module = _module(tmp_path, vt_key=vt_key, mb_key=mb_key)
    result = module.analyze(_wire_reference(tmp_path, _NONEXISTENT_SHA256), tmp_path)
    _skip_if_source_errored(result)
    file_entity = next(e for e in result.entities if e.entity_type is EntityType.FILE_HASH)
    assert file_entity.attributes["present_in"] == [], "a synthetic hash must be in neither corpus"
    assert any(
        "not present in the malwarebazaar corpus" in f.summary.lower() for f in result.findings
    ), "the MalwareBazaar hash_not_found finding must fire live"
    assert any("not present in virustotal" in f.summary.lower() for f in result.findings), (
        "the VirusTotal 404 finding must fire live"
    )
    assert not [e for e in result.entities if e.entity_type is EntityType.MALWARE_FAMILY]
    print(f"\n[live both sources] nonexistent={_NONEXISTENT_SHA256} confirmed absent from both")  # noqa: T201


@pytest.mark.integration
def test_integration_malwarebazaar_throttle_is_loud_not_silent(tmp_path: Path) -> None:
    """A live MalwareBazaar throttle/error is a RateLimitedError/DataSourceError, never a hit."""
    mb_key = os.environ.get("MALWAREBAZAAR_API_KEY")
    if not mb_key:
        pytest.skip("set MALWAREBAZAAR_API_KEY to run the live MalwareBazaar test")
    from modules.analysis.classifier import MalwareBazaarSource

    config = ClassifierConfig(malwarebazaar_api_key=mb_key)
    http = JsonHttpClient(
        config.timeout_seconds, RateLimiter(config.malwarebazaar_min_interval_seconds)
    )
    source = MalwareBazaarSource(config.malwarebazaar_url, http, mb_key)
    try:
        report = source.lookup(_EICAR_SHA256)
    except RateLimitedError as exc:
        pytest.skip(f"malwarebazaar throttled: {exc}")
    except _UNREACHABLE as exc:
        pytest.skip(f"malwarebazaar unreachable: {exc}")
    # EICAR may or may not be in the corpus, but the query_status branch must be decisive:
    # a present hit carries a signature/metadata; a miss is present=False — never a crash.
    assert report.status in {"ok", "hash_not_found", "no_result", "no_results"}
    print(f"\n[live MalwareBazaar] eicar status={report.status} present={report.present}")  # noqa: T201
