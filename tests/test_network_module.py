"""Tests for the network ingestion module (modules.ingestion.network).

Unit tests inject a fixture runner that lays down known Zeek/Suricata logs, so the
mapping, provenance, error handling, and progress logic are exercised without
pulling images. One integration test (``@pytest.mark.integration``) runs the real
pinned containers over the committed sample PCAP; it is deselected by default.
"""

from __future__ import annotations

import shutil
import subprocess
from datetime import timedelta
from pathlib import Path

import pytest

from core.contracts import (
    EntityType,
    ForensicModule,
    ModuleRegistry,
    RelationshipType,
    validate_result,
)
from core.evidence.view import EvidenceView
from modules.ingestion.network import (
    DockerContainerRunner,
    MissingLogError,
    NetworkConfig,
    NetworkModule,
    RulesetError,
    ToolExecutionError,
    ToolRun,
    build_module,
)
from modules.ingestion.network.config import SURICATA_IMAGE, ZEEK_IMAGE

_FIXTURES = Path(__file__).parent / "fixtures" / "network"
_ZEEK_FIX = _FIXTURES / "zeek"
_EVE_FIX = _FIXTURES / "suricata" / "eve.json"
_SAMPLE_PCAP = _FIXTURES / "sample.pcap"
_RULESET_FIX = _FIXTURES / "suricata.rules"

_ZEEK_DIGEST = "zeek/zeek@sha256:0941e5f6b28232cc34afd1338e5a47aeb598db548eaf8b54152d7967d13a2808"
_ZEEK_VERSION = "zeek version 7.0.10"
_SURI_DIGEST = (
    "jasonish/suricata@sha256:19afc9bdbb37f46c7f3c128e0d95ef1debceacddccd2a7d2c987e417fccfe741"
)
_SURI_VERSION = "This is Suricata version 7.0.7 RELEASE"

_ALL_ZEEK_LOGS = ("conn.log", "dns.log", "http.log", "ssl.log", "files.log")


class FixtureRunner:
    """A ContainerRunner stub that copies fixture logs and returns a canned ToolRun."""

    def __init__(
        self,
        *,
        zeek_rc: int = 0,
        suri_rc: int = 0,
        zeek_stderr: str = "",
        suri_stderr: str = "",
        omit_zeek: tuple[str, ...] = (),
        omit_eve: bool = False,
    ) -> None:
        self.zeek_rc = zeek_rc
        self.suri_rc = suri_rc
        self.zeek_stderr = zeek_stderr
        self.suri_stderr = suri_stderr
        self.omit_zeek = omit_zeek
        self.omit_eve = omit_eve

    def run_zeek(self, pcap: Path, out_dir: Path) -> ToolRun:
        out_dir.mkdir(parents=True, exist_ok=True)
        for name in _ALL_ZEEK_LOGS:
            if name not in self.omit_zeek:
                shutil.copy(_ZEEK_FIX / name, out_dir / name)
        return ToolRun(
            self.zeek_rc, "", self.zeek_stderr, ZEEK_IMAGE, _ZEEK_DIGEST, _ZEEK_VERSION, out_dir
        )

    def run_suricata(self, pcap: Path, ruleset: Path, out_dir: Path) -> ToolRun:
        out_dir.mkdir(parents=True, exist_ok=True)
        if not self.omit_eve:
            shutil.copy(_EVE_FIX, out_dir / "eve.json")
        return ToolRun(
            self.suri_rc, "", self.suri_stderr, SURICATA_IMAGE, _SURI_DIGEST, _SURI_VERSION, out_dir
        )


def _evidence(
    tmp_path: Path, *, evidence_type: str = "pcap", name: str = "capture.pcap"
) -> EvidenceView:
    path = tmp_path / name
    path.write_bytes(b"\xd4\xc3\xb2\xa1dummy")  # content is ignored by the fixture runner
    return EvidenceView(
        evidence_id="EV-9",
        sha256="a" * 64,
        copy_path=path,
        original_filename=name,
        evidence_type=evidence_type,
        size_bytes=path.stat().st_size,
    )


def _ruleset(tmp_path: Path) -> Path:
    path = tmp_path / "rules" / "suricata.rules"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text('alert ip any any -> any any (msg:"x"; sid:1; rev:1;)\n')
    return path


def _config(tmp_path: Path, **over: object) -> NetworkConfig:
    return NetworkConfig.build(suricata_ruleset_path=_ruleset(tmp_path), **over)  # type: ignore[arg-type]


def _analyze(tmp_path: Path, runner: FixtureRunner | None = None, progress=None):  # noqa: ANN001
    module = NetworkModule(_config(tmp_path), runner=runner or FixtureRunner())
    return module.analyze(_evidence(tmp_path), tmp_path / "wd", progress=progress)


def _by_type(result, entity_type):  # noqa: ANN001
    return [e for e in result.entities if e.entity_type is entity_type]


def _normalized(result, entity_type):  # noqa: ANN001
    return {e.normalized_value for e in _by_type(result, entity_type)}


# --- entity / relationship mapping -----------------------------------------


def test_entity_counts_and_types(tmp_path: Path) -> None:
    result = _analyze(tmp_path)
    assert _normalized(result, EntityType.IP) == {"10.0.0.5", "93.184.216.34", "8.8.8.8"}
    assert _normalized(result, EntityType.DOMAIN) == {
        "example.com",
        "malware.test",
        "secure.example.net",
    }
    assert _normalized(result, EntityType.URL) == {"http://example.com/index.html"}
    assert len(_by_type(result, EntityType.FILE_HASH)) == 1
    assert len(result.entities) == 8  # deduped across logs


def test_relationship_counts_and_provenance(tmp_path: Path) -> None:
    result = _analyze(tmp_path)
    kinds = [r.relationship_type for r in result.relationships]
    assert kinds.count(RelationshipType.CONNECTED_TO) == 2
    assert kinds.count(RelationshipType.RESOLVED_TO) == 1
    assert len(result.relationships) == 3
    for rel in result.relationships:
        assert rel.evidence_id == "EV-9"  # provenance
        assert rel.source_module == "ingestion.network"


def test_resolved_to_links_domain_to_ip(tmp_path: Path) -> None:
    result = _analyze(tmp_path)
    resolved = [
        r for r in result.relationships if r.relationship_type is RelationshipType.RESOLVED_TO
    ]
    assert len(resolved) == 1
    assert resolved[0].source.normalized_value == "example.com"
    assert resolved[0].target.normalized_value == "93.184.216.34"


def test_file_hash_prefers_sha256(tmp_path: Path) -> None:
    result = _analyze(tmp_path)
    file_hashes = _by_type(result, EntityType.FILE_HASH)
    assert file_hashes[0].attributes["hash_type"] == "sha256"


# --- timestamps (R8) --------------------------------------------------------


def test_all_timestamps_are_utc_aware_with_companion(tmp_path: Path) -> None:
    result = _analyze(tmp_path)
    for entity in result.entities:
        assert entity.first_seen.utcoffset() == timedelta(0)
        assert entity.first_seen_original_tz == "UTC"
        assert entity.last_seen_original_tz == "UTC"
    for rel in result.relationships:
        assert rel.timestamp.utcoffset() == timedelta(0)
        assert rel.timestamp_original_tz == "UTC"
    for finding in result.findings:
        assert finding.timestamp.utcoffset() == timedelta(0)
        assert finding.timestamp_original_tz == "UTC"


# --- findings ---------------------------------------------------------------


def test_alerts_become_findings_with_signature_details(tmp_path: Path) -> None:
    result = _analyze(tmp_path)
    assert len(result.findings) == 2  # the 'flow' event is not an alert
    joined = "\n".join(f.summary for f in result.findings)
    assert "2100498" in joined  # signature id
    assert "GPL ATTACK_RESPONSE id check returned root" in joined  # signature name
    assert "severity 2" in joined
    # The confirmed-match vs. malicious distinction is kept in the text.
    for finding in result.findings:
        assert "not a determination that the traffic is malicious" in finding.summary
        assert finding.output_type == "confirmed"
        assert finding.module_id == "ingestion.network"


# --- artifacts --------------------------------------------------------------


def test_artifacts_hashed_and_carry_image_digest_and_tool_version(tmp_path: Path) -> None:
    result = _analyze(tmp_path)
    # 5 zeek logs + eve.json.
    assert len(result.artifacts) == 6
    by_name = {a.path.name: a for a in result.artifacts}
    conn = by_name["conn.log"]
    import hashlib

    assert conn.sha256 == hashlib.sha256(conn.path.read_bytes()).hexdigest()
    assert conn.attributes["image_digest"] == _ZEEK_DIGEST
    assert conn.attributes["tool_version"] == _ZEEK_VERSION
    assert conn.attributes["tool"] == "zeek"
    eve = by_name["eve.json"]
    assert eve.attributes["image_digest"] == _SURI_DIGEST
    assert eve.attributes["tool_version"] == _SURI_VERSION
    assert eve.attributes["tool"] == "suricata"


# --- fail-loud behaviour ----------------------------------------------------


def test_nonzero_zeek_exit_raises_with_stderr(tmp_path: Path) -> None:
    runner = FixtureRunner(zeek_rc=1, zeek_stderr="zeek: fatal: boom")
    with pytest.raises(ToolExecutionError, match="boom"):
        _analyze(tmp_path, runner=runner)


def test_nonzero_suricata_exit_raises_with_stderr(tmp_path: Path) -> None:
    runner = FixtureRunner(suri_rc=1, suri_stderr="suricata: rule load failed")
    with pytest.raises(ToolExecutionError, match="rule load failed"):
        _analyze(tmp_path, runner=runner)


def test_missing_required_zeek_log_raises(tmp_path: Path) -> None:
    runner = FixtureRunner(omit_zeek=("conn.log",))
    with pytest.raises(MissingLogError, match="conn.log"):
        _analyze(tmp_path, runner=runner)


def test_missing_eve_json_raises(tmp_path: Path) -> None:
    runner = FixtureRunner(omit_eve=True)
    with pytest.raises(MissingLogError, match="eve.json"):
        _analyze(tmp_path, runner=runner)


def test_no_ruleset_configured_raises(tmp_path: Path) -> None:
    module = NetworkModule(NetworkConfig(suricata_ruleset_path=None), runner=FixtureRunner())
    with pytest.raises(RulesetError, match="no Suricata ruleset"):
        module.analyze(_evidence(tmp_path), tmp_path / "wd")


def test_unreadable_ruleset_raises(tmp_path: Path) -> None:
    missing = tmp_path / "nope" / "missing.rules"
    module = NetworkModule(NetworkConfig(suricata_ruleset_path=missing), runner=FixtureRunner())
    with pytest.raises(RulesetError, match="missing or unreadable"):
        module.analyze(_evidence(tmp_path), tmp_path / "wd")


def test_optional_zeek_logs_absent_is_not_an_error(tmp_path: Path) -> None:
    # No dns/http/ssl/files traffic is normal; only conn.log is required.
    runner = FixtureRunner(omit_zeek=("dns.log", "http.log", "ssl.log", "files.log"))
    result = _analyze(tmp_path, runner=runner)
    assert _normalized(result, EntityType.IP) == {"10.0.0.5", "93.184.216.34", "8.8.8.8"}
    assert _by_type(result, EntityType.DOMAIN) == []


# --- supports() gate --------------------------------------------------------


def test_supports_gates_on_pcap(tmp_path: Path) -> None:
    module = build_module()
    assert module.supports(_evidence(tmp_path, evidence_type="pcap")) is True
    assert module.supports(_evidence(tmp_path, evidence_type="pcapng")) is True
    assert module.supports(_evidence(tmp_path, evidence_type="text", name="notes.txt")) is False
    assert module.supports(_evidence(tmp_path, evidence_type="memory", name="mem.raw")) is False
    # Recognized by extension when the type is generic.
    assert module.supports(_evidence(tmp_path, evidence_type="blob", name="c.pcapng")) is True


# --- confirmed output + contract conformance -------------------------------


def test_confirmed_output_has_no_confidence(tmp_path: Path) -> None:
    result = _analyze(tmp_path)
    assert all(e.confidence is None for e in result.entities)
    assert all(r.confidence is None for r in result.relationships)
    validate_result("confirmed", result)


def test_module_conformance_and_registration() -> None:
    module = build_module()
    assert isinstance(module, ForensicModule)
    assert module.module_id == "ingestion.network"
    assert module.output_type == "confirmed"
    registry = ModuleRegistry()
    registry.register(module)
    assert "ingestion.network" in registry


# --- progress reporting -----------------------------------------------------


def test_progress_is_reported_through_stages(tmp_path: Path) -> None:
    events: list[tuple[str, int]] = []
    _analyze(tmp_path, progress=lambda message, percent: events.append((message, percent)))
    messages = [m for m, _ in events]
    assert "running Zeek" in messages
    assert "running Suricata" in messages
    assert events[-1] == ("complete", 100)
    percents = [p for _, p in events]
    assert percents == sorted(percents)  # monotonic


# --- Celery task ------------------------------------------------------------


def test_celery_task_runs_module_and_reports_progress(tmp_path: Path, monkeypatch) -> None:
    from modules.ingestion.network import tasks

    runner = FixtureRunner()
    monkeypatch.setattr(tasks, "_build_runner", lambda config: runner)
    states: list[dict] = []
    monkeypatch.setattr(tasks.analyze_pcap_task, "update_state", lambda **kw: states.append(kw))

    evidence = _evidence(tmp_path)
    ruleset = _ruleset(tmp_path)
    summary = tasks.analyze_pcap_task.apply(
        kwargs={
            "evidence_id": evidence.evidence_id,
            "sha256": evidence.sha256,
            "copy_path": str(evidence.copy_path),
            "original_filename": evidence.original_filename,
            "evidence_type": evidence.evidence_type,
            "size_bytes": evidence.size_bytes,
            "suricata_ruleset_path": str(ruleset),
        },
        throw=True,
    ).get()

    assert summary == {"entities": 8, "relationships": 3, "findings": 2, "artifacts": 6}
    assert any(s.get("state") == "PROGRESS" for s in states)


# --- parser units -----------------------------------------------------------


def test_zeek_reader_raises_on_malformed_line(tmp_path: Path) -> None:
    from modules.ingestion.network import zeek

    bad = tmp_path / "conn.log"
    bad.write_text('{"ts":1.0}\nNOT JSON\n')
    with pytest.raises(ValueError):  # json.JSONDecodeError is a ValueError
        zeek.read_json_log(bad)


def test_suricata_reader_filters_non_alert_events(tmp_path: Path) -> None:
    from modules.ingestion.network import suricata

    alerts = suricata.read_alerts(_EVE_FIX)
    assert [a.signature_id for a in alerts] == [2100498, 2013028]
    assert alerts[0].severity == 2


def test_suricata_reader_skips_incomplete_alerts_and_blank_lines(tmp_path: Path) -> None:
    from modules.ingestion.network import suricata

    eve = tmp_path / "eve.json"
    eve.write_text(
        "\n"  # blank line
        '{"event_type":"alert","alert":{"signature":"no sid here"}}\n'  # missing signature_id
        '{"timestamp":"2020-06-05T12:00:00.0+0000","event_type":"alert",'
        '"alert":{"signature_id":42,"signature":"S"}}\n'  # no severity/category
    )
    alerts = suricata.read_alerts(eve)
    assert len(alerts) == 1
    assert alerts[0].signature_id == 42
    assert alerts[0].severity is None
    assert alerts[0].category is None


def test_zeek_reader_skips_blank_lines(tmp_path: Path) -> None:
    from modules.ingestion.network import zeek

    log = tmp_path / "conn.log"
    log.write_text('{"ts":1.0,"id.orig_h":"1.1.1.1","id.resp_h":"2.2.2.2"}\n\n')
    assert len(zeek.parse_conn_log(log)) == 1


def test_best_hash_prefers_strongest_then_falls_back() -> None:
    from modules.ingestion.network.module import _best_hash
    from modules.ingestion.network.zeek import FileRecord

    def rec(**kw: object) -> FileRecord:
        base = {"ts": 1.0, "md5": None, "sha1": None, "sha256": None, "mime_type": None}
        base.update(kw)
        return FileRecord(**base)  # type: ignore[arg-type]

    assert _best_hash(rec(sha256="c" * 64, sha1="b" * 40, md5="a" * 32)) == ("c" * 64, "sha256")
    assert _best_hash(rec(sha1="b" * 40, md5="a" * 32)) == ("b" * 40, "sha1")
    assert _best_hash(rec(md5="a" * 32)) == ("a" * 32, "md5")
    assert _best_hash(rec()) == (None, None)


def test_iso_utc_handles_naive_and_offset() -> None:
    from modules.ingestion.network.module import _iso_utc

    assert _iso_utc("2020-06-05T12:33:19+00:00").utcoffset() == timedelta(0)
    naive = _iso_utc("2020-06-05T12:33:19")  # no offset -> treated as UTC
    assert naive.utcoffset() == timedelta(0)


# --- integration (real containers) -----------------------------------------


def _docker_available() -> bool:
    if shutil.which("docker") is None:
        return False
    try:
        return subprocess.run(["docker", "info"], capture_output=True, timeout=30).returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def _sample_file_content() -> bytes:
    """The known HTTP-served file bytes, loaded from the PCAP generator."""
    import importlib.util

    spec = importlib.util.spec_from_file_location(
        "sample_pcap_gen", _FIXTURES / "make_sample_pcap.py"
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    content: bytes = module.FILE_CONTENT
    return content


@pytest.mark.integration
def test_integration_real_zeek_and_suricata(tmp_path: Path) -> None:
    import hashlib

    if not _docker_available():
        pytest.skip("docker not available for the integration test")

    workdir = tmp_path / "wd"
    workdir.mkdir()
    copy = workdir / "sample.pcap"
    shutil.copy(_SAMPLE_PCAP, copy)
    evidence = EvidenceView(
        evidence_id="EV-INT",
        sha256="a" * 64,
        copy_path=copy,
        original_filename="sample.pcap",
        evidence_type="pcap",
        size_bytes=copy.stat().st_size,
    )
    config = NetworkConfig.build(suricata_ruleset_path=_RULESET_FIX)
    module = NetworkModule(config, runner=DockerContainerRunner(config))

    result = module.analyze(evidence, workdir)

    # conn.log / dns.log entities.
    ips = _normalized(result, EntityType.IP)
    assert "10.0.0.5" in ips and "8.8.8.8" in ips
    assert "example.com" in _normalized(result, EntityType.DOMAIN)

    # http.log -> a URL entity and its host, from the real Zeek run.
    assert "http://example.com/malware.bin" in _normalized(result, EntityType.URL)
    assert "example.com" in _normalized(result, EntityType.DOMAIN)

    # files.log -> a FileHash whose value is the SHA-256 of the known file content,
    # computed by real Zeek (not asserted against a hand-written fixture).
    expected_sha256 = hashlib.sha256(_sample_file_content()).hexdigest()
    file_hashes = _by_type(result, EntityType.FILE_HASH)
    assert len(file_hashes) == 1
    assert file_hashes[0].attributes["hash_type"] == "sha256"
    assert file_hashes[0].value == expected_sha256

    # Artifacts carry the real image digest + tool version.
    artifact_names = {a.path.name for a in result.artifacts}
    assert {"conn.log", "http.log", "files.log", "eve.json"} <= artifact_names
    conn = next(a for a in result.artifacts if a.path.name == "conn.log")
    assert "sha256" in conn.attributes["image_digest"]
    assert "7.0" in conn.attributes["tool_version"]
