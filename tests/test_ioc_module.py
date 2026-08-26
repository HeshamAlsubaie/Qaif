"""Tests for the IOC ingestion module (modules.ingestion.ioc).

Pure-Python: the module operates on a file in a workdir and returns a
ModuleResult, so these need no database or object store. Evidence is a minimal
stub satisfying the contract's Evidence protocol (evidence_id + sha256).
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

import pytest

from core.contracts import (
    Entity,
    EntityType,
    ForensicModule,
    ModuleRegistry,
    ModuleResult,
    validate_result,
)
from modules.ingestion.ioc import (
    IocConfig,
    IocModule,
    YaraConfigurationError,
    YaraMatch,
    build_module,
)
from modules.ingestion.ioc.defang import refang
from modules.ingestion.ioc.exclusions import classify_reserved_ip, match_allowlisted_domain

# Public IOC test vectors, not credentials (documented in docs/ENVIRONMENT.md §9):
# the empty-input MD5/SHA1/SHA256 digests, the EIP-55 spec's example EVM address,
# and a public example Bitcoin address. Each carries an allowlist pragma.
_MD5 = "d41d8cd98f00b204e9800998ecf8427e"  # pragma: allowlist secret
_SHA1 = "da39a3ee5e6b4b0d3255bfef95601890afd80709"  # pragma: allowlist secret
_SHA256 = (
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"  # pragma: allowlist secret
)
_EVM = "0x52908400098527886E0F7030069857D2E4169EE7"  # pragma: allowlist secret
_BTC = "1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN2"  # pragma: allowlist secret

# Every supported type. Network indicators appear in BOTH live and defanged form;
# hashes/wallets/mutex/registry have no conventional defanged form (live only).
FIXTURE_DOC = f"""\
Domains: evil.com and defanged bad[.]com
IPv4: 8.8.8.8 and defanged 9.9.9[.]9
IPv6: 2606:4700:4700::1111 and defanged 2606[:]4700[:]4700[:][:]2222
URLs: http://evil.com/a.php?id=1 and defanged hxxps://phish[.]net/login
Emails: admin@evil.com and defanged user[at]bad[.]com
Hashes: {_MD5} {_SHA1} {_SHA256}
Wallets: {_EVM} {_BTC}
Mutex: Global\\MalwareMutex
Registry: HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run
"""


@dataclass(frozen=True)
class StubEvidence:
    """A minimal object satisfying the contract's Evidence protocol."""

    copy_path: Path
    evidence_id: str = "EV-1"
    sha256: str = "a" * 64
    original_filename: str = "evidence.txt"
    evidence_type: str = "text"
    size_bytes: int = 0


class StubScanner:
    """A YARA scanner stub: returns preset matches without needing libyara."""

    def __init__(self, matches: list[YaraMatch]) -> None:
        self._matches = matches
        self.scanned: list[tuple[Path, Path]] = []

    def scan(self, rules_path: Path, target: Path) -> list[YaraMatch]:
        self.scanned.append((rules_path, target))
        return list(self._matches)


def _evidence(workdir: Path, doc: str, *, name: str = "evidence.txt") -> tuple[StubEvidence, bytes]:
    """Write *doc* as the verified copy in *workdir*; return the evidence + bytes."""
    workdir.mkdir(parents=True, exist_ok=True)
    data = doc.encode("utf-8")
    path = workdir / name
    path.write_bytes(data)
    evidence = StubEvidence(copy_path=path, original_filename=name, size_bytes=len(data))
    return evidence, data


def _run(
    tmp_path: Path,
    doc: str,
    *,
    config: IocConfig | None = None,
    scanner: object | None = None,
) -> ModuleResult:
    workdir = tmp_path / "wd"
    evidence, _ = _evidence(workdir, doc)
    module = IocModule(config=config, scanner=scanner)  # type: ignore[arg-type]
    return module.analyze(evidence, workdir)


def _by_type(result: ModuleResult, entity_type: EntityType) -> list[Entity]:
    return [e for e in result.entities if e.entity_type is entity_type]


def _normalized(result: ModuleResult, entity_type: EntityType) -> set[str]:
    return {e.normalized_value for e in _by_type(result, entity_type)}


# --- every supported type, live and defanged --------------------------------


def test_extracts_every_supported_type(tmp_path: Path) -> None:
    result = _run(tmp_path, FIXTURE_DOC)
    assert _normalized(result, EntityType.DOMAIN) >= {"evil.com", "bad.com", "phish.net"}
    assert _normalized(result, EntityType.IP) >= {
        "8.8.8.8",
        "9.9.9.9",
        "2606:4700:4700::1111",
        "2606:4700:4700::2222",
    }
    assert _normalized(result, EntityType.URL) >= {
        "http://evil.com/a.php?id=1",
        "https://phish.net/login",
    }
    assert _normalized(result, EntityType.EMAIL_ADDRESS) >= {"admin@evil.com", "user@bad.com"}
    assert _normalized(result, EntityType.FILE_HASH) == {_MD5, _SHA1, _SHA256}
    assert len(_by_type(result, EntityType.MUTEX)) == 1
    assert len(_by_type(result, EntityType.REGISTRY_KEY)) == 1
    assert len(_by_type(result, EntityType.WALLET)) == 2


def test_defanged_and_live_both_recognized(tmp_path: Path) -> None:
    result = _run(tmp_path, FIXTURE_DOC)
    # The defanged domain/ip/email/url carry defanged=True; their live twins False.
    domains = {e.normalized_value: e for e in _by_type(result, EntityType.DOMAIN)}
    assert domains["bad.com"].attributes["defanged"] is True
    assert domains["evil.com"].attributes["defanged"] is False
    ips = {e.normalized_value: e for e in _by_type(result, EntityType.IP)}
    assert ips["9.9.9.9"].attributes["defanged"] is True
    assert ips["8.8.8.8"].attributes["defanged"] is False


def test_hash_algorithm_recorded(tmp_path: Path) -> None:
    result = _run(tmp_path, FIXTURE_DOC)
    algos = {
        e.normalized_value: e.attributes["hash_type"]
        for e in _by_type(result, EntityType.FILE_HASH)
    }
    assert algos == {_MD5: "md5", _SHA1: "sha1", _SHA256: "sha256"}


def test_url_host_emitted_as_domain_for_correlation(tmp_path: Path) -> None:
    # The approved design: a URL is first-class AND its host is emitted so a URL
    # and a bare host correlate on the host.
    result = _run(tmp_path, "see http://evil.com/a.php?id=1 here")
    assert "http://evil.com/a.php?id=1" in _normalized(result, EntityType.URL)
    assert "evil.com" in _normalized(result, EntityType.DOMAIN)


# --- false-positive traps ---------------------------------------------------


TRAPS = """\
version 10.0.0.1 and v4.2.1.8 are versions
1.2.3.4.5 is a dotted decimal inside a longer number
timestamps 12:34:56 and 2024.01.15 and 10:30:45
path C:\\Windows\\System32\\drivers\\etc\\hosts is not a registry key
base64 TVqQAAe3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855AAAA==
url with email http://track.evil.io/c?email=victim@target.com&n=1
"""


def test_false_positive_traps_produce_no_bad_entities(tmp_path: Path) -> None:
    result = _run(tmp_path, TRAPS)
    ips = _normalized(result, EntityType.IP)
    assert "10.0.0.1" not in ips  # "version 10.0.0.1"
    assert "4.2.1.8" not in ips  # "v4.2.1.8"
    assert not any(ip.startswith("1.2.3.4") for ip in ips)  # dotted-in-longer
    # No hash extracted from the 64-hex embedded in a base64 blob.
    assert _by_type(result, EntityType.FILE_HASH) == []
    # No registry key from a filesystem path (no hive prefix).
    assert _by_type(result, EntityType.REGISTRY_KEY) == []
    # The email inside the URL query is not extracted; the host domain is.
    assert _by_type(result, EntityType.EMAIL_ADDRESS) == []
    assert "target.com" not in _normalized(result, EntityType.DOMAIN)
    assert "track.evil.io" in _normalized(result, EntityType.DOMAIN)


def test_filename_is_not_a_domain(tmp_path: Path) -> None:
    result = _run(tmp_path, "attachment report.pdf and photo.jpg and payload.exe")
    assert _by_type(result, EntityType.DOMAIN) == []


# --- provenance / offsets ---------------------------------------------------


def test_every_entity_carries_provenance(tmp_path: Path) -> None:
    result = _run(tmp_path, FIXTURE_DOC)
    assert result.entities  # non-empty
    for entity in result.entities:
        for key in ("byte_offset", "byte_length", "line_number", "raw_match", "defanged"):
            assert key in entity.attributes
        assert entity.attributes["line_number"] >= 1


def test_offsets_resolve_back_to_source_substring(tmp_path: Path) -> None:
    workdir = tmp_path / "wd"
    evidence, data = _evidence(workdir, FIXTURE_DOC)
    result = IocModule().analyze(evidence, workdir)
    for entity in result.entities:
        start = entity.attributes["byte_offset"]
        length = entity.attributes["byte_length"]
        sliced = data[start : start + length].decode("utf-8", "surrogateescape")
        assert sliced == entity.attributes["raw_match"], entity


# --- exclusions -------------------------------------------------------------


EXCLUSION_DOC = """\
private 192.168.1.1 here
allowlisted microsoft.com here
public 8.8.8.8 stays
"""


def _exclusions(result: ModuleResult) -> list[dict[str, object]]:
    payload = json.loads(result.artifacts[0].path.read_text())
    exclusions: list[dict[str, object]] = payload["exclusions"]
    return exclusions


def test_private_ip_and_allowlisted_domain_excluded_with_rule_and_offset(tmp_path: Path) -> None:
    config = IocConfig.build(benign_domains=["microsoft.com"])
    workdir = tmp_path / "wd"
    evidence, data = _evidence(workdir, EXCLUSION_DOC)
    result = IocModule(config=config).analyze(evidence, workdir)

    excl = {e["value"]: e for e in _exclusions(result)}
    assert "192.168.1.1" in excl
    assert excl["192.168.1.1"]["rule"] == "RFC1918 private"
    assert "microsoft.com" in excl
    assert "benign-domain allowlist" in excl["microsoft.com"]["rule"]  # type: ignore[operator]

    # Each exclusion's offset resolves back to the source substring.
    for record in excl.values():
        start = record["byte_offset"]
        length = record["byte_length"]
        assert isinstance(start, int) and isinstance(length, int)
        assert data[start : start + length].decode() == record["raw_match"]

    # The excluded values are NOT emitted as entities; the public IP still is.
    assert "192.168.1.1" not in _normalized(result, EntityType.IP)
    assert "microsoft.com" not in _normalized(result, EntityType.DOMAIN)
    assert "8.8.8.8" in _normalized(result, EntityType.IP)


def test_subdomain_of_allowlisted_domain_excluded(tmp_path: Path) -> None:
    config = IocConfig.build(benign_domains=["microsoft.com"])
    result = _run(tmp_path, "cdn.microsoft.com and evil.com", config=config)
    assert "cdn.microsoft.com" not in _normalized(result, EntityType.DOMAIN)
    assert "evil.com" in _normalized(result, EntityType.DOMAIN)


def test_url_with_non_global_host_is_excluded(tmp_path: Path) -> None:
    # A URL whose host is a private IP is excluded, so a benign/internal URL does
    # not leak while its host is filtered — recorded in the artifact.
    result = _run(tmp_path, "internal http://192.168.0.5/admin here")
    assert _by_type(result, EntityType.URL) == []
    excluded_urls = [e for e in _exclusions(result) if e["entity_type"] == "URL"]
    assert len(excluded_urls) == 1
    assert excluded_urls[0]["rule"] == "RFC1918 private"


def test_exclusion_artifact_is_hashed_and_hash_recorded(tmp_path: Path) -> None:
    config = IocConfig.build(benign_domains=["microsoft.com"])
    workdir = tmp_path / "wd"
    evidence, _ = _evidence(workdir, EXCLUSION_DOC)
    result = IocModule(config=config).analyze(evidence, workdir)

    artifact = result.artifacts[0]
    recomputed = hashlib.sha256(artifact.path.read_bytes()).hexdigest()
    assert artifact.sha256 == recomputed
    assert artifact.evidence_id == "EV-1"


def test_exclusion_artifact_written_even_when_empty(tmp_path: Path) -> None:
    result = _run(tmp_path, "just evil.com nothing excluded")
    assert len(result.artifacts) == 1
    assert _exclusions(result) == []


# --- reserved-range classification (unit) -----------------------------------


@pytest.mark.parametrize(
    ("ip", "rule"),
    [
        ("192.168.1.1", "RFC1918 private"),
        ("10.0.0.1", "RFC1918 private"),
        ("127.0.0.1", "loopback"),
        ("169.254.1.1", "link-local"),
        ("100.64.0.1", "CGNAT (RFC6598)"),
        ("203.0.113.9", "documentation range (RFC5737/RFC3849)"),
        ("2001:db8::1", "documentation range (RFC5737/RFC3849)"),
        ("fe80::1", "link-local"),
        ("fc00::1", "private/unique-local"),
        ("224.0.0.1", "multicast"),
        ("0.0.0.0", "unspecified"),  # noqa: S104 (test vector, not a bind address)
        ("240.0.0.1", "reserved"),
    ],
)
def test_classify_reserved_ip(ip: str, rule: str) -> None:
    assert classify_reserved_ip(ip) == rule


def test_classify_reserved_ip_keeps_global() -> None:
    assert classify_reserved_ip("8.8.8.8") is None
    assert classify_reserved_ip("2606:4700:4700::1111") is None
    assert classify_reserved_ip("not-an-ip") is None


def test_match_allowlisted_domain() -> None:
    allow = frozenset({"example.com"})
    assert match_allowlisted_domain("example.com", allow) == "example.com"
    assert match_allowlisted_domain("a.example.com", allow) == "example.com"
    assert match_allowlisted_domain("notexample.com", allow) is None
    assert match_allowlisted_domain("example.com", frozenset()) is None


# --- YARA -------------------------------------------------------------------


def test_unreadable_yara_ruleset_raises(tmp_path: Path) -> None:
    missing = tmp_path / "rules" / "does_not_exist.yar"
    config = IocConfig.build(yara_rules_path=missing)
    with pytest.raises(YaraConfigurationError):
        _run(tmp_path, "evil.com", config=config)


def test_yara_ruleset_that_is_a_directory_raises(tmp_path: Path) -> None:
    a_dir = tmp_path / "ruledir"
    a_dir.mkdir()
    config = IocConfig.build(yara_rules_path=a_dir)
    with pytest.raises(YaraConfigurationError):
        _run(tmp_path, "evil.com", config=config)


def test_yara_matches_emitted_as_findings(tmp_path: Path) -> None:
    rules = tmp_path / "rules.yar"
    rules.write_text("rule Dummy { condition: true }")
    scanner = StubScanner([YaraMatch(rule="EvilBeacon", offsets=(0, 128, 256))])
    config = IocConfig.build(yara_rules_path=rules)
    result = _run(tmp_path, "evil.com", config=config, scanner=scanner)

    assert len(result.findings) == 1
    finding = result.findings[0]
    assert "EvilBeacon" in finding.summary
    assert "0" in finding.summary and "128" in finding.summary
    assert finding.output_type == "confirmed"
    assert finding.evidence_id == "EV-1"
    assert finding.module_id == "ingestion.ioc"
    assert scanner.scanned  # the scanner really ran


def test_no_yara_configured_means_no_findings(tmp_path: Path) -> None:
    result = _run(tmp_path, FIXTURE_DOC)
    assert result.findings == []


# --- contract conformance ---------------------------------------------------


def test_module_satisfies_forensic_module_protocol() -> None:
    module = build_module()
    assert isinstance(module, ForensicModule)
    assert module.module_id == "ingestion.ioc"
    assert module.output_type == "confirmed"


def test_supports_is_a_real_content_gate() -> None:
    module = build_module()
    text = StubEvidence(copy_path=Path("report.txt"), evidence_type="log")
    by_extension = StubEvidence(
        copy_path=Path("r.txt"), evidence_type="blob", original_filename="report.txt"
    )
    binary = StubEvidence(
        copy_path=Path("capture.pcap"), evidence_type="pcap", original_filename="capture.pcap"
    )
    assert module.supports(text) is True
    assert module.supports(by_extension) is True  # generic type, text extension
    assert module.supports(binary) is False  # binary evidence is routed elsewhere


def test_module_registers_in_registry() -> None:
    registry = ModuleRegistry()
    registry.register(build_module())
    assert "ingestion.ioc" in registry
    assert registry.get("ingestion.ioc").output_type == "confirmed"


def test_confirmed_output_carries_no_confidence(tmp_path: Path) -> None:
    result = _run(tmp_path, FIXTURE_DOC)
    assert all(e.confidence is None for e in result.entities)
    # The module's own output passes the contract's confirmed/confidence gate.
    validate_result("confirmed", result)


def test_contract_rejects_a_confirmed_module_that_emits_confidence() -> None:
    # A confirmed module that (wrongly) set a confidence must be rejected by the
    # contract — proven here through the real module's declared output_type.
    module = build_module()
    when = datetime(2024, 1, 1, tzinfo=UTC)
    entity_with_confidence = Entity.model_validate(
        {
            "entity_type": EntityType.DOMAIN,
            "value": "evil.com",
            "first_seen": when,
            "last_seen": when,
            "source_module": module.module_id,
            "confidence": 0.9,
        }
    )
    bad_result = ModuleResult(output_type=module.output_type, entities=[entity_with_confidence])
    with pytest.raises(ValueError, match="confirmed"):
        validate_result(module.output_type, bad_result)


# --- unit: defang -----------------------------------------------------------


@pytest.mark.parametrize(
    ("defanged", "live"),
    [
        ("hxxp://a.com", "http://a.com"),
        ("hXXps://a.com", "https://a.com"),
        ("1.1.1[.]1", "1.1.1.1"),
        ("1.1.1(.)1", "1.1.1.1"),
        ("example[dot]com", "example.com"),
        ("example(dot)com", "example.com"),
        ("user[at]example.com", "user@example.com"),
        ("hxxp[://]evil[.]com", "http://evil.com"),
        ("http[:]//evil.com", "http://evil.com"),
    ],
)
def test_refang(defanged: str, live: str) -> None:
    assert refang(defanged) == live
