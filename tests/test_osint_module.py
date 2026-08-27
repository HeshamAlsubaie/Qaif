"""Tests for the passive-OSINT enrichment module (modules.analysis.osint).

All four sources are mocked for unit tests: fake sources return normalized
:class:`OsintObservation` objects (exercising the aggregation, anonymizer scoring, reference
parsing, and graph mapping), and a fake HTTP client returns queued backend payloads
(exercising each backend's response parsing and the passive-only endpoint discipline) — all
without a live lookup. Every claim the task makes has a test that proves it:

* the OTX ``X-OTX-API-KEY`` header is attached and authenticated pulse data is parsed (not the
  anonymous public tier);
* an IPQS HTTP-200 ``{"success": false}`` body is handled as an unavailable/limitation, never
  parsed as data and never a crash;
* a Shodan 404 / an OTX no-pulses answer become "no data" findings, not errors;
* two sources agreeing on an anonymizer flag => higher confidence; contradicting => BOTH
  recorded with the disagreement in limitations;
* no anonymizer/reputation claim is emitted without naming its source;
* NO write/scan endpoint is ever requested by any backend (behavioural proof over every call);
* the Shodan ``key=`` query param and the IPQS key path segment are redacted from any error;
* a probabilistic entity without confidence is rejected by the contract;
* a re-run hits cache and makes zero network calls.

Integration tests (``@pytest.mark.integration``) hit the real Shodan/OTX/AbuseIPDB/IPQS APIs and
are co-located under ``modules/analysis/osint/tests``; deselected by default.
"""

from __future__ import annotations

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
from modules.analysis.crypto.cache import ResponseCache
from modules.analysis.crypto.errors import DataSourceError, RateLimitedError
from modules.analysis.osint import (
    AbuseIpdbSource,
    IpQualityScoreSource,
    OsintConfig,
    OsintModule,
    OsintObservation,
    OsintReferenceError,
    OtxSource,
    ShodanSource,
    build_module,
    redact_secrets,
)
from modules.analysis.osint.sources import (
    AnonymizerAssertion,
    CachingOsintSource,
    ExposedService,
    ReputationSignal,
    ThreatAssociation,
    observation_from_dict,
    observation_to_dict,
)

_IP = "8.8.8.8"
_DOMAIN = "example.com"


# --- fakes -----------------------------------------------------------------


class FakeSource:
    """An injectable OsintSource returning one observation or raising, counting calls."""

    def __init__(
        self,
        source_name,
        observation=None,
        error=None,
        *,
        supports_ip=True,
        supports_domain=True,
    ):
        self.source_name = source_name
        self.supports_ip = supports_ip
        self.supports_domain = supports_domain
        self._observation = observation
        self._error = error
        self.calls = 0

    def lookup(self, kind, value):
        self.calls += 1
        if self._error is not None:
            raise self._error
        assert self._observation is not None
        return self._observation


class FakeHttp:
    """A JsonHttpClient stand-in returning queued backend payloads and recording calls."""

    def __init__(self, status_payloads=None, json_payloads=None):
        self._status = list(status_payloads or [])
        self._json = list(json_payloads or [])
        self.status_calls: list[tuple[str, dict[str, str] | None, frozenset[int]]] = []
        self.json_calls: list[str] = []

    def get_json_or_status(self, url, *, extra_headers=None, missing_statuses=frozenset()):
        self.status_calls.append((url, extra_headers, missing_statuses))
        return self._status.pop(0)

    def get_json(self, url):
        self.json_calls.append(url)
        return self._json.pop(0)


# --- observation builders --------------------------------------------------


def _shodan_host(ports=(80, 443)) -> OsintObservation:
    services = tuple(
        ExposedService(port=p, transport="tcp", product="nginx", module="http") for p in ports
    )
    return OsintObservation(
        source="Shodan",
        present=True,
        status="host_found",
        services=services,
        metadata={"org": "Google LLC", "asn": "AS15169", "open_ports": list(ports)},
    )


def _shodan_absent() -> OsintObservation:
    return OsintObservation(source="Shodan", present=False, status="no_host_data")


def _shodan_resolved(ip="93.184.216.34") -> OsintObservation:
    return OsintObservation(source="Shodan", present=True, status="resolved", resolved_ips=(ip,))


def _otx_present() -> OsintObservation:
    return OsintObservation(
        source="OTX",
        present=True,
        status="pulses_found",
        associations=(
            ThreatAssociation("Emotet Campaign", "pulse", "OTX", "OTX pulse"),
            ThreatAssociation("Emotet", "malware_family", "OTX", "OTX pulse malware_families"),
        ),
        metadata={"pulse_count": 1},
    )


def _otx_absent() -> OsintObservation:
    return OsintObservation(source="OTX", present=False, status="no_pulses")


def _abuseipdb(score=90, is_tor=True, reports=12) -> OsintObservation:
    return OsintObservation(
        source="AbuseIPDB",
        present=True,
        status="checked",
        anonymizer=(AnonymizerAssertion("tor", is_tor, "AbuseIPDB", "AbuseIPDB isTor"),),
        reputation=(
            ReputationSignal("abuse_confidence_score", float(score), "0-100", "AbuseIPDB", "check"),
        ),
        metadata={"total_reports": reports, "usage_type": "Data Center", "isp": "X"},
    )


def _ipqs(fraud=75, vpn=False, proxy=True, tor=True) -> OsintObservation:
    return OsintObservation(
        source="IPQualityScore",
        present=True,
        status="success",
        anonymizer=(
            AnonymizerAssertion("vpn", vpn, "IPQualityScore", "IPQS vpn"),
            AnonymizerAssertion("proxy", proxy, "IPQualityScore", "IPQS proxy"),
            AnonymizerAssertion("tor", tor, "IPQualityScore", "IPQS tor"),
        ),
        reputation=(ReputationSignal("fraud_score", float(fraud), "0-100", "IPQualityScore", "f"),),
        metadata={"recent_abuse": True, "isp": "Y"},
    )


def _ipqs_unavailable() -> OsintObservation:
    return OsintObservation(
        source="IPQualityScore",
        present=False,
        status="unavailable",
        limitation="IPQS unavailable (success=false): you have exceeded your request quota",
    )


# --- evidence / module helpers ---------------------------------------------


def _evidence(tmp_path: Path, reference: str, *, evidence_type: str = "ip") -> EvidenceView:
    ref = tmp_path / "ref.txt"
    ref.write_text(reference, encoding="utf-8")
    return EvidenceView(
        evidence_id="EV-OS",
        sha256="b" * 64,
        copy_path=ref,
        original_filename="ref.txt",
        evidence_type=evidence_type,
        size_bytes=ref.stat().st_size,
    )


def _module(
    *,
    shodan=None,
    otx=None,
    abuseipdb=None,
    ipqs=None,
    **cfg: Any,
) -> OsintModule:
    def _wrap(name, spec, **flags):
        if isinstance(spec, Exception):
            return FakeSource(name, error=spec, **flags)
        return FakeSource(name, observation=spec, **flags)

    return OsintModule(
        OsintConfig(**cfg),
        shodan_source=_wrap("Shodan", shodan if shodan is not None else _shodan_absent()),
        otx_source=_wrap("OTX", otx if otx is not None else _otx_absent()),
        abuseipdb_source=_wrap(
            "AbuseIPDB",
            abuseipdb if abuseipdb is not None else _abuseipdb(score=0, is_tor=False, reports=0),
            supports_domain=False,
        ),
        ipqualityscore_source=_wrap(
            "IPQualityScore",
            ipqs if ipqs is not None else _ipqs(),
            supports_domain=False,
        ),
    )


def _entities(result: ModuleResult, entity_type: EntityType) -> list[Entity]:
    return [e for e in result.entities if e.entity_type is entity_type]


def _indicator(result: ModuleResult) -> Entity:
    return next(
        e
        for e in result.entities
        if e.source_module == "analysis.osint"
        and e.entity_type in (EntityType.IP, EntityType.DOMAIN)
    )


# === backend: Shodan =======================================================


def test_shodan_host_parses_services_and_ports() -> None:
    http = FakeHttp(
        status_payloads=[
            (
                200,
                {
                    "ports": [443, 80],
                    "data": [
                        {
                            "port": 80,
                            "transport": "tcp",
                            "product": "nginx",
                            "_shodan": {"module": "http"},
                        }
                    ],
                    "org": "Google LLC",
                    "asn": "AS15169",
                    "hostnames": ["dns.google"],
                },
            )
        ]
    )
    source = ShodanSource("https://api.shodan.io", http, "SKEY")  # type: ignore[arg-type]
    obs = source.lookup("ip", _IP)
    assert obs.present is True and obs.status == "host_found"
    assert obs.metadata["open_ports"] == [80, 443]
    assert obs.services[0].port == 80 and obs.services[0].module == "http"
    # The key rode in the query param; /shodan/host was the endpoint; 404 declared missing.
    url, _headers, missing = http.status_calls[0]
    assert "/shodan/host/" in url and "key=SKEY" in url and 404 in missing


def test_shodan_host_404_is_no_data_not_error() -> None:
    http = FakeHttp(status_payloads=[(404, None)])
    source = ShodanSource("https://api.shodan.io", http, "SKEY")  # type: ignore[arg-type]
    obs = source.lookup("ip", _IP)
    assert obs.present is False and obs.status == "no_host_data"


def test_shodan_resolve_domain_uses_dns_resolve() -> None:
    http = FakeHttp(status_payloads=[(200, {_DOMAIN: "93.184.216.34"})])
    source = ShodanSource("https://api.shodan.io", http, "SKEY")  # type: ignore[arg-type]
    obs = source.lookup("domain", _DOMAIN)
    assert obs.present is True and obs.resolved_ips == ("93.184.216.34",)
    assert "/dns/resolve" in http.status_calls[0][0]


def test_shodan_requires_key() -> None:
    source = ShodanSource("https://api.shodan.io", FakeHttp(), None)  # type: ignore[arg-type]
    with pytest.raises(DataSourceError, match="SHODAN_API_KEY"):
        source.lookup("ip", _IP)


# === backend: OTX — authenticated header, not the anonymous tier ===========


def test_otx_attaches_api_key_header_and_parses_authenticated_pulses() -> None:
    http = FakeHttp(
        status_payloads=[
            (
                200,
                {
                    "pulse_info": {
                        "pulses": [
                            {"name": "Emotet Campaign", "malware_families": ["Emotet"]},
                            {
                                "name": "Bad Infra",
                                "malware_families": [{"display_name": "Trickbot"}],
                            },
                        ]
                    },
                },
            )
        ]
    )
    source = OtxSource("https://otx.alienvault.com/api/v1", http, "OKEY")  # type: ignore[arg-type]
    obs = source.lookup("ip", _IP)
    # Authenticated data (pulses) parsed — NOT the anonymous public-only tier.
    assert obs.present is True and obs.status == "pulses_found"
    pulses = [a.label for a in obs.associations if a.kind == "pulse"]
    families = [a.label for a in obs.associations if a.kind == "malware_family"]
    assert pulses == ["Emotet Campaign", "Bad Infra"]
    assert families == ["Emotet", "Trickbot"]
    # The X-OTX-API-KEY header (with the key) was attached — the whole point of authentication.
    _url, headers, _missing = http.status_calls[0]
    assert headers == {"X-OTX-API-KEY": "OKEY"}


def test_otx_404_is_no_data_not_error() -> None:
    http = FakeHttp(status_payloads=[(404, None)])
    source = OtxSource("https://otx.alienvault.com/api/v1", http, "OKEY")  # type: ignore[arg-type]
    obs = source.lookup("ip", _IP)
    assert obs.present is False and obs.status == "not_found"


def test_otx_zero_pulses_is_no_data_not_error() -> None:
    http = FakeHttp(status_payloads=[(200, {"pulse_info": {"pulses": []}})])
    source = OtxSource("https://otx.alienvault.com/api/v1", http, "OKEY")  # type: ignore[arg-type]
    obs = source.lookup("ip", _IP)
    assert obs.present is False and obs.status == "no_pulses"


def test_otx_requires_key() -> None:
    source = OtxSource("https://otx.alienvault.com/api/v1", FakeHttp(), None)  # type: ignore[arg-type]
    with pytest.raises(DataSourceError, match="OTX_API_KEY"):
        source.lookup("ip", _IP)


# === backend: AbuseIPDB ====================================================


def test_abuseipdb_parses_score_and_tor_not_pii() -> None:
    http = FakeHttp(
        status_payloads=[
            (
                200,
                {
                    "data": {
                        "abuseConfidenceScore": 90,
                        "totalReports": 12,
                        "isTor": True,
                        "usageType": "Data Center",
                        "isp": "X",
                        "countryCode": "US",
                    }
                },
            )
        ]
    )
    source = AbuseIpdbSource("https://api.abuseipdb.com/api/v2", http, "AKEY", 90)  # type: ignore[arg-type]
    obs = source.lookup("ip", _IP)
    assert obs.reputation[0].value == 90.0
    assert obs.anonymizer[0].kind == "tor" and obs.anonymizer[0].value is True
    # The Key header was sent; /check was the endpoint; no reporter identities were kept.
    _url, headers, _missing = http.status_calls[0]
    assert headers == {"Key": "AKEY", "Accept": "application/json"}
    assert "reports" not in obs.metadata  # only the count, never the reporter list


def test_abuseipdb_402_is_a_limitation_not_a_crash() -> None:
    http = FakeHttp(status_payloads=[(402, {"errors": [{"detail": "too large"}]})])
    source = AbuseIpdbSource("https://api.abuseipdb.com/api/v2", http, "AKEY", 365)  # type: ignore[arg-type]
    obs = source.lookup("ip", _IP)
    assert obs.present is False and obs.status == "tier_limited"
    assert obs.limitation and "402" in obs.limitation


def test_abuseipdb_rejects_domain() -> None:
    source = AbuseIpdbSource("https://api.abuseipdb.com/api/v2", FakeHttp(), "AKEY", 90)  # type: ignore[arg-type]
    with pytest.raises(DataSourceError, match="IP addresses"):
        source.lookup("domain", _DOMAIN)


# === backend: IPQS — the HTTP-200 success:false trap =======================


def test_ipqs_success_false_is_unavailable_not_data_not_crash() -> None:
    # HTTP 200 (IPQS always returns 200) but success=false, e.g. exhausted credits.
    http = FakeHttp(json_payloads=[{"success": False, "message": "you have exceeded your quota"}])
    source = IpQualityScoreSource("https://www.ipqualityscore.com/api", http, "QKEY")  # type: ignore[arg-type]
    obs = source.lookup("ip", _IP)
    assert obs.present is False and obs.status == "unavailable"
    assert obs.limitation and "success=false" in obs.limitation
    # NOT parsed as data: no anonymizer / reputation claim was manufactured from a failure body.
    assert obs.anonymizer == () and obs.reputation == ()


def test_ipqs_success_true_parses_flags_and_fraud() -> None:
    http = FakeHttp(
        json_payloads=[
            {
                "success": True,
                "vpn": True,
                "proxy": True,
                "tor": False,
                "fraud_score": 85,
                "recent_abuse": True,
                "ISP": "Z",
                "country_code": "US",
            }
        ]
    )
    source = IpQualityScoreSource("https://www.ipqualityscore.com/api", http, "QKEY")  # type: ignore[arg-type]
    obs = source.lookup("ip", _IP)
    flags = {a.kind: a.value for a in obs.anonymizer}
    assert flags == {"vpn": True, "proxy": True, "tor": False}
    assert obs.reputation[0].name == "fraud_score" and obs.reputation[0].value == 85.0
    # The key was a path segment, not a query param.
    assert "/json/ip/QKEY/" in http.json_calls[0]


def test_ipqs_rejects_domain() -> None:
    source = IpQualityScoreSource("https://www.ipqualityscore.com/api", FakeHttp(), "QKEY")  # type: ignore[arg-type]
    with pytest.raises(DataSourceError, match="IP addresses"):
        source.lookup("domain", _DOMAIN)


# === key redaction (R7 / §9) ===============================================


def test_redact_secrets_masks_shodan_query_and_ipqs_path() -> None:
    key = "SUPERSECRETKEY"  # pragma: allowlist secret
    shodan_url = f"https://api.shodan.io/shodan/host/1.2.3.4?key={key}"
    ipqs_url = f"https://www.ipqualityscore.com/api/json/ip/{key}/1.2.3.4"
    assert key not in redact_secrets(shodan_url, [key])
    assert key not in redact_secrets(ipqs_url, [key])
    assert redact_secrets("nothing here", [None, ""]) == "nothing here"


class _RaisingHttp:
    """An HTTP client whose calls fail with the full (key-bearing) URL in the message."""

    def get_json_or_status(self, url, *, extra_headers=None, missing_statuses=frozenset()):
        raise DataSourceError(f"HTTP 401 reading {url}: Unauthorized")

    def get_json(self, url):
        raise DataSourceError(f"failed to read {url}: boom")


def test_shodan_key_redacted_from_raised_error() -> None:
    key = "SHODANKEY123"  # pragma: allowlist secret
    source = ShodanSource("https://api.shodan.io", _RaisingHttp(), key)  # type: ignore[arg-type]
    with pytest.raises(DataSourceError) as excinfo:
        source.lookup("ip", _IP)
    assert key not in str(excinfo.value)  # the query-param key never leaks into the error


def test_ipqs_key_redacted_from_raised_error() -> None:
    key = "IPQSKEY456"  # pragma: allowlist secret
    source = IpQualityScoreSource("https://www.ipqualityscore.com/api", _RaisingHttp(), key)  # type: ignore[arg-type]
    with pytest.raises(DataSourceError) as excinfo:
        source.lookup("ip", _IP)
    assert key not in str(excinfo.value)  # the path-segment key never leaks into the error


# === passive-only: no write/scan endpoint is ever requested ================


_FORBIDDEN_URL_TOKENS = (
    "scan",
    "/report",
    "bulk",
    "blocklist",
    "clear-address",
    "allowlist",
    "/dns/domain",
    "host/search",
)


def test_no_write_or_scan_endpoint_is_ever_called() -> None:
    """Exercise every backend on every kind and prove each only ever GETs a lookup endpoint."""
    requested: list[str] = []

    class _RecordingHttp:
        def get_json_or_status(self, url, *, extra_headers=None, missing_statuses=frozenset()):
            requested.append(url)
            if "/shodan/host/" in url:
                return 200, {"ports": [80], "data": []}
            if "/dns/resolve" in url:
                return 200, {_DOMAIN: "93.184.216.34"}
            if "/indicators/" in url:
                return 200, {"pulse_info": {"pulses": []}}
            if "/check" in url:
                return 200, {"data": {"abuseConfidenceScore": 0, "isTor": False}}
            raise AssertionError(f"unexpected URL: {url}")

        def get_json(self, url):
            requested.append(url)
            return {"success": True, "fraud_score": 0}

    http: Any = _RecordingHttp()
    ShodanSource("https://api.shodan.io", http, "K").lookup("ip", _IP)
    ShodanSource("https://api.shodan.io", http, "K").lookup("domain", _DOMAIN)
    OtxSource("https://otx.alienvault.com/api/v1", http, "K").lookup("ip", _IP)
    OtxSource("https://otx.alienvault.com/api/v1", http, "K").lookup("domain", _DOMAIN)
    AbuseIpdbSource("https://api.abuseipdb.com/api/v2", http, "K", 90).lookup("ip", _IP)
    IpQualityScoreSource("https://www.ipqualityscore.com/api", http, "K").lookup("ip", _IP)

    assert requested, "the backends must have made calls"
    for url in requested:
        for token in _FORBIDDEN_URL_TOKENS:
            assert token not in url, f"forbidden endpoint token {token!r} in requested URL {url}"
    # And the allowed lookup endpoints WERE used.
    joined = " ".join(requested)
    for allowed in ("/shodan/host/", "/dns/resolve", "/indicators/", "/check", "/json/ip/"):
        assert allowed in joined


# === module: anonymizer aggregation (confidence from source agreement) =====


def test_two_sources_agree_on_tor_raises_confidence(tmp_path: Path) -> None:
    module = _module(
        abuseipdb=_abuseipdb(is_tor=True),
        ipqs=_ipqs(tor=True, proxy=True, vpn=False),
        agreement_confidence=0.9,
        single_source_confidence=0.5,
        disagreement_confidence=0.3,
    )
    result = module.analyze(_evidence(tmp_path, _IP), tmp_path)
    anon = _indicator(result).attributes["anonymizer"]
    assert anon["tor"]["value"] is True
    assert anon["tor"]["agreement"] == "multi-source"
    assert anon["tor"]["confidence"] == pytest.approx(0.9)
    assert sorted(anon["tor"]["asserted_by"]) == ["AbuseIPDB", "IPQualityScore"]
    # proxy is asserted by IPQS alone -> single-source, lower confidence.
    assert anon["proxy"]["agreement"] == "single-source"
    assert anon["proxy"]["confidence"] == pytest.approx(0.5)


def test_sources_disagree_on_tor_records_both_and_notes_it(tmp_path: Path) -> None:
    module = _module(
        abuseipdb=_abuseipdb(is_tor=False),
        ipqs=_ipqs(tor=True),
        agreement_confidence=0.9,
        single_source_confidence=0.5,
        disagreement_confidence=0.25,
    )
    result = module.analyze(_evidence(tmp_path, _IP), tmp_path)
    anon = _indicator(result).attributes["anonymizer"]["tor"]
    assert anon["agreement"] == "disagreement"
    assert anon["confidence"] == pytest.approx(0.25)
    # BOTH assertions are recorded, neither silently chosen.
    assert anon["asserted_by"] == {"IPQualityScore": True, "AbuseIPDB": False}
    finding = next(f for f in result.findings if "anonymizer assessment" in f.summary.lower())
    assert "disagreement" in finding.limitations.lower()
    assert "IPQualityScore" in finding.limitations and "AbuseIPDB" in finding.limitations


def test_no_anonymizer_or_reputation_claim_without_source(tmp_path: Path) -> None:
    module = _module(abuseipdb=_abuseipdb(is_tor=True), ipqs=_ipqs(tor=True))
    result = module.analyze(_evidence(tmp_path, _IP), tmp_path)
    indicator = _indicator(result)
    # Every anonymizer verdict names the sources that asserted it.
    for verdict in indicator.attributes["anonymizer"].values():
        assert verdict["asserted_by"], "an anonymizer verdict must name its source(s)"
        assert verdict["bases"], "an anonymizer verdict must record each source's basis"
    # Every reputation signal names its source.
    for signal in indicator.attributes["reputation"]:
        assert signal["source"], "a reputation score must name its source"
    # The anonymizer finding text names sources; the reputation findings name theirs.
    anon_finding = next(f for f in result.findings if "anonymizer assessment" in f.summary.lower())
    assert "IPQualityScore" in anon_finding.summary or "AbuseIPDB" in anon_finding.summary
    assert any("AbuseIPDB reports an abuse-confidence" in f.summary for f in result.findings)
    assert any("IPQualityScore reports fraud_score" in f.summary for f in result.findings)


# === module: no-data is a visible finding, not an error ====================


def test_shodan_and_otx_no_data_are_findings_not_errors(tmp_path: Path) -> None:
    module = _module(shodan=_shodan_absent(), otx=_otx_absent())
    result = module.analyze(_evidence(tmp_path, _IP), tmp_path)
    assert any("shodan has no passive data" in f.summary.lower() for f in result.findings)
    assert any("no threat-intel pulses" in f.summary.lower() for f in result.findings)
    assert not any("lookup failed" in e.message.lower() for e in result.errors)


def test_ipqs_unavailable_is_a_visible_limitation_not_a_data_claim(tmp_path: Path) -> None:
    module = _module(ipqs=_ipqs_unavailable())
    result = module.analyze(_evidence(tmp_path, _IP), tmp_path)
    ipqs_finding = next(
        f for f in result.findings if "ipqualityscore is unavailable" in f.summary.lower()
    )
    assert "success=false" in ipqs_finding.summary.lower()
    # IPQS asserted nothing, so it must not appear as a source of any anonymizer verdict.
    for verdict in _indicator(result).attributes["anonymizer"].values():
        assert "IPQualityScore" not in verdict["asserted_by"]


# === module: threat-intel associations & resolution edges ==================


def test_otx_family_becomes_entity_and_associated_with_edge(tmp_path: Path) -> None:
    module = _module(otx=_otx_present())
    result = module.analyze(_evidence(tmp_path, _IP), tmp_path)
    families = _entities(result, EntityType.MALWARE_FAMILY)
    assert [e.value for e in families] == ["Emotet"]
    assert families[0].attributes["assigned_by"] == ["OTX"]
    edges = [
        r for r in result.relationships if r.relationship_type is RelationshipType.ASSOCIATED_WITH
    ]
    assert len(edges) == 1
    assert edges[0].source.entity_type is EntityType.IP
    assert edges[0].target.entity_type is EntityType.MALWARE_FAMILY


def test_domain_resolution_emits_resolved_to_edge(tmp_path: Path) -> None:
    module = _module(shodan=_shodan_resolved("93.184.216.34"), otx=_otx_absent())
    result = module.analyze(_evidence(tmp_path, _DOMAIN, evidence_type="domain"), tmp_path)
    domain = _indicator(result)
    assert domain.entity_type is EntityType.DOMAIN
    edges = [r for r in result.relationships if r.relationship_type is RelationshipType.RESOLVED_TO]
    assert len(edges) == 1
    assert edges[0].source.entity_type is EntityType.DOMAIN
    assert edges[0].target.entity_type is EntityType.IP
    assert edges[0].target.value == "93.184.216.34"


def test_domain_notes_ip_scoped_sources_are_skipped(tmp_path: Path) -> None:
    module = _module(shodan=_shodan_resolved(), otx=_otx_absent())
    result = module.analyze(_evidence(tmp_path, _DOMAIN, evidence_type="domain"), tmp_path)
    skip = next(f for f in result.findings if "ip-scoped" in f.summary.lower())
    assert "AbuseIPDB" in skip.summary and "IPQualityScore" in skip.summary
    # Being IP-scoped, they must not appear as consulted sources on the domain entity.
    consulted = _indicator(result).attributes["consulted_sources"]
    assert "AbuseIPDB" not in consulted and "IPQualityScore" not in consulted


# === module: source failure surfaced, never swallowed ======================


def test_source_failure_surfaced_as_error_and_finding_not_swallowed(tmp_path: Path) -> None:
    module = _module(shodan=DataSourceError("shodan down"), otx=_otx_present())
    result = module.analyze(_evidence(tmp_path, _IP), tmp_path)
    assert any("shodan lookup failed" in e.message.lower() for e in result.errors)
    assert any("shodan could not be consulted" in f.summary.lower() for f in result.findings)
    # ...and it did NOT lose the OTX result.
    assert _entities(result, EntityType.MALWARE_FAMILY)


def test_all_sources_failing_still_returns_a_valid_result(tmp_path: Path) -> None:
    module = _module(
        shodan=DataSourceError("s"),
        otx=DataSourceError("o"),
        abuseipdb=RateLimitedError("a"),
        ipqs=DataSourceError("i"),
    )
    result = module.analyze(_evidence(tmp_path, _IP), tmp_path)
    assert len(result.errors) == 4
    assert len(_entities(result, EntityType.IP)) == 1
    validate_result("probabilistic", result)


# === module: probabilistic output (R4) =====================================


def test_everything_carries_confidence(tmp_path: Path) -> None:
    module = _module(
        shodan=_shodan_host(), otx=_otx_present(), abuseipdb=_abuseipdb(), ipqs=_ipqs()
    )
    result = module.analyze(_evidence(tmp_path, _IP), tmp_path)
    assert result.entities and result.relationships
    assert all(e.confidence is not None for e in result.entities)
    assert all(r.confidence is not None for r in result.relationships)
    validate_result("probabilistic", result)


def test_probabilistic_entity_without_confidence_rejected_by_contract() -> None:
    now = datetime(2024, 1, 1, tzinfo=UTC)
    entity = Entity.model_validate(
        {
            "entity_type": EntityType.IP,
            "value": _IP,
            "first_seen": now,
            "last_seen": now,
            "source_module": "analysis.osint",
        }
    )
    assert entity.confidence is None
    with pytest.raises(ValueError, match="confidence"):
        validate_result(
            "probabilistic", ModuleResult(output_type="probabilistic", entities=[entity])
        )


def test_every_finding_is_probabilistic_with_reasoning(tmp_path: Path) -> None:
    module = _module(
        shodan=_shodan_host(), otx=_otx_present(), abuseipdb=_abuseipdb(), ipqs=_ipqs()
    )
    result = module.analyze(_evidence(tmp_path, _IP), tmp_path)
    assert result.findings
    for finding in result.findings:
        assert finding.output_type == "probabilistic"
        assert finding.confidence is not None
        assert finding.method_description.strip()
        assert finding.limitations.strip()
        assert finding.evidence_id == "EV-OS"
    # Standing discipline: every finding discloses this is passive, not an active scan.
    assert all("active scan" in f.limitations.lower() for f in result.findings)
    assert all("never about a person" in f.limitations.lower() for f in result.findings)


def test_no_artifacts_are_emitted(tmp_path: Path) -> None:
    result = _module(shodan=_shodan_host(), otx=_otx_present()).analyze(
        _evidence(tmp_path, _IP), tmp_path
    )
    assert result.artifacts == []


# === module: the indicator entity ==========================================


def test_indicator_entity_keyed_and_carries_provenance(tmp_path: Path) -> None:
    module = _module(
        shodan=_shodan_host(ports=(22, 80)), otx=_otx_absent(), abuseipdb=_abuseipdb(), ipqs=_ipqs()
    )
    result = module.analyze(_evidence(tmp_path, _IP), tmp_path)
    ip = _indicator(result)
    assert ip.entity_type is EntityType.IP and ip.value == _IP
    assert ip.normalized_value == normalize_value(EntityType.IP, _IP)
    assert ip.attributes["open_ports"] == [22, 80]
    assert sorted(ip.attributes["consulted_sources"]) == [
        "AbuseIPDB",
        "IPQualityScore",
        "OTX",
        "Shodan",
    ]


# === reference parsing / gating / conformance ==============================


def test_generic_indicator_autodetects_ip_vs_domain(tmp_path: Path) -> None:
    ip_result = _module().analyze(_evidence(tmp_path, _IP, evidence_type="indicator"), tmp_path)
    assert _indicator(ip_result).entity_type is EntityType.IP
    dom_result = _module(shodan=_shodan_absent()).analyze(
        _evidence(tmp_path, _DOMAIN, evidence_type="ioc"), tmp_path
    )
    assert _indicator(dom_result).entity_type is EntityType.DOMAIN


def test_json_reference_with_indicator_field(tmp_path: Path) -> None:
    result = _module().analyze(_evidence(tmp_path, f'{{"ip": "{_IP}"}}'), tmp_path)
    assert _indicator(result).value == _IP


def test_invalid_ip_is_rejected(tmp_path: Path) -> None:
    with pytest.raises(OsintReferenceError, match="not a valid IP"):
        _module().analyze(_evidence(tmp_path, "999.999.1.1", evidence_type="ip"), tmp_path)


def test_invalid_domain_is_rejected(tmp_path: Path) -> None:
    with pytest.raises(OsintReferenceError, match="not a valid domain"):
        _module().analyze(_evidence(tmp_path, "nodothere", evidence_type="domain"), tmp_path)


def test_empty_or_missing_reference_raises(tmp_path: Path) -> None:
    with pytest.raises(OsintReferenceError, match="empty"):
        _module().analyze(_evidence(tmp_path, "   "), tmp_path)
    missing = EvidenceView(
        evidence_id="EV-OS",
        sha256="b" * 64,
        copy_path=tmp_path / "nope.txt",
        original_filename="nope.txt",
        evidence_type="ip",
        size_bytes=0,
    )
    with pytest.raises(OsintReferenceError, match="missing"):
        _module().analyze(missing, tmp_path)


def test_json_without_indicator_is_rejected(tmp_path: Path) -> None:
    with pytest.raises(OsintReferenceError, match="names no indicator"):
        _module().analyze(_evidence(tmp_path, '{"foo": "bar"}'), tmp_path)


def test_supports_gates_on_ip_or_domain_type(tmp_path: Path) -> None:
    module = _module()
    for good in ("ip", "ipv4", "domain", "hostname", "indicator", "ioc"):
        assert module.supports(_evidence(tmp_path, _IP, evidence_type=good)) is True
    for bad in ("pcap", "file-hash", "wallet", "memory-image"):
        assert module.supports(_evidence(tmp_path, _IP, evidence_type=bad)) is False


def test_config_rejects_incoherent_confidence() -> None:
    with pytest.raises(ValueError, match="within"):
        OsintConfig(agreement_confidence=1.5)
    with pytest.raises(ValueError, match="single_source_confidence"):
        OsintConfig(agreement_confidence=0.4, single_source_confidence=0.9)
    with pytest.raises(ValueError, match="disagreement_confidence"):
        OsintConfig(single_source_confidence=0.3, disagreement_confidence=0.6)


def test_module_conformance_and_registration() -> None:
    module = _module()
    assert isinstance(module, ForensicModule)
    assert module.module_id == "analysis.osint"
    assert module.output_type == "probabilistic"
    registry = ModuleRegistry()
    registry.register(module)
    assert "analysis.osint" in registry


def test_build_module_factory(monkeypatch: pytest.MonkeyPatch) -> None:
    for key in (
        "SHODAN_API_KEY",
        "OTX_API_KEY",
        "ABUSEIPDB_API_KEY",
        "IPQUALITYSCORE_API_KEY",
        "OSINT_CACHE_DIR",
    ):
        monkeypatch.delenv(key, raising=False)
    module = build_module()
    assert module.module_id == "analysis.osint" and module.output_type == "probabilistic"


def test_config_from_env(monkeypatch: pytest.MonkeyPatch) -> None:
    for key in ("SHODAN_API_KEY", "OTX_API_KEY", "ABUSEIPDB_API_KEY", "IPQUALITYSCORE_API_KEY"):
        monkeypatch.delenv(key, raising=False)
    monkeypatch.setenv("SHODAN_API_KEY", "sk")  # pragma: allowlist secret
    monkeypatch.setenv("OSINT_AGREEMENT_CONFIDENCE", "0.77")
    config = OsintConfig.from_env()
    assert config.shodan_api_key == "sk"  # pragma: allowlist secret
    assert config.agreement_confidence == pytest.approx(0.77)


def test_relationship_type_has_associated_with() -> None:
    # The contract enum gained ASSOCIATED_WITH (contracts-code change, flagged in the report).
    assert RelationshipType.ASSOCIATED_WITH.value == "ASSOCIATED_WITH"


# === caching: a re-run makes zero network calls ============================


def test_rerun_hits_cache_and_makes_zero_network_calls(tmp_path: Path) -> None:
    inner = FakeSource("Shodan", observation=_shodan_host())
    cached = CachingOsintSource(inner, ResponseCache(tmp_path / "cache", ttl_seconds=3600))
    first = cached.lookup("ip", _IP)
    second = cached.lookup("ip", _IP)
    assert inner.calls == 1  # the re-run added ZERO backend calls
    assert first.services[0].port == second.services[0].port


def test_caching_source_caches_no_data_answer(tmp_path: Path) -> None:
    inner = FakeSource("OTX", observation=_otx_absent())
    cached = CachingOsintSource(inner, ResponseCache(tmp_path / "cache", ttl_seconds=3600))
    assert cached.lookup("ip", _IP).present is False
    assert cached.lookup("ip", _IP).present is False  # served from cache
    assert inner.calls == 1  # a "no data" answer is not re-queried


# === serialization round-trip (used by the cache) ==========================


def test_observation_dict_round_trip_preserves_every_field() -> None:
    obs = OsintObservation(
        source="IPQualityScore",
        present=True,
        status="success",
        anonymizer=(AnonymizerAssertion("tor", True, "IPQualityScore", "IPQS tor"),),
        reputation=(ReputationSignal("fraud_score", 85.0, "0-100", "IPQualityScore", "f"),),
        services=(ExposedService(443, "tcp", "nginx", "https"),),
        resolved_ips=("1.2.3.4",),
        associations=(ThreatAssociation("Emotet", "malware_family", "OTX", "pulse"),),
        metadata={"isp": "Z"},
        limitation="none",
    )
    restored = observation_from_dict(observation_to_dict(obs))
    assert restored == obs


# === more backend edge cases (parsing discipline) ==========================


def test_shodan_domain_no_resolution_is_no_data() -> None:
    http = FakeHttp(status_payloads=[(200, {_DOMAIN: None})])
    source = ShodanSource("https://api.shodan.io", http, "SKEY")  # type: ignore[arg-type]
    obs = source.lookup("domain", _DOMAIN)
    assert obs.present is False and obs.status == "no_resolution"


def test_abuseipdb_bad_shape_raises() -> None:
    http = FakeHttp(status_payloads=[(200, {"not_data": {}})])
    source = AbuseIpdbSource("https://api.abuseipdb.com/api/v2", http, "AKEY", 90)  # type: ignore[arg-type]
    with pytest.raises(DataSourceError, match="unexpected AbuseIPDB"):
        source.lookup("ip", _IP)


def test_ipqs_non_object_body_raises() -> None:
    http = FakeHttp(json_payloads=["not-a-dict"])
    source = IpQualityScoreSource("https://www.ipqualityscore.com/api", http, "QKEY")  # type: ignore[arg-type]
    with pytest.raises(DataSourceError, match="non-object body"):
        source.lookup("ip", _IP)
