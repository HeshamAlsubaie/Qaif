"""Unit tests for the CVE sources — NVD parse, OTX/VT context, dormant MISP/OpenCTI, round-trip.

No network: each source is driven by a stub HTTP client returning a canned ``(status, payload)`` (or
raising), so the parsing, the honest not_found / not_configured states, and R7 redaction are proven
without a live API. The NVD fixture mirrors a real NVD 2.0 record for CVE-2021-44228 (Log4Shell).
"""

from __future__ import annotations

from typing import Any, cast

import pytest

from modules.analysis.crypto.errors import DataSourceError
from modules.analysis.crypto.http import JsonHttpClient
from modules.lookup.cve import (
    MispCveSource,
    NvdSource,
    OpenCtiCveSource,
    OtxCveSource,
    VirusTotalCveSource,
    cve_report_from_dict,
    cve_report_to_dict,
)
from modules.lookup.cve.report import CveReport


class _StubHttp:
    """A JsonHttpClient stand-in: returns a canned answer (or raises) and records the call."""

    def __init__(
        self,
        *,
        get_result: tuple[int, Any] | Exception | None = None,
        post_result: object | Exception | None = None,
    ) -> None:
        self._get_result = get_result
        self._post_result = post_result
        self.get_calls: list[tuple[str, dict[str, str] | None, frozenset[int]]] = []
        self.post_calls: list[tuple[str, dict[str, Any], dict[str, str] | None]] = []

    def get_json_or_status(
        self,
        url: str,
        *,
        extra_headers: dict[str, str] | None = None,
        missing_statuses: frozenset[int] = frozenset(),
    ) -> tuple[int, Any]:
        self.get_calls.append((url, extra_headers, missing_statuses))
        if isinstance(self._get_result, Exception):
            raise self._get_result
        assert self._get_result is not None
        return self._get_result

    def post_json(
        self, url: str, body: dict[str, Any], extra_headers: dict[str, str] | None = None
    ) -> object:
        self.post_calls.append((url, body, extra_headers))
        if isinstance(self._post_result, Exception):
            raise self._post_result
        return self._post_result


def _http(stub: _StubHttp) -> JsonHttpClient:
    return cast(JsonHttpClient, stub)


# A trimmed but faithful NVD 2.0 record for CVE-2021-44228 (Log4Shell). Public data, no secret.
_NVD_LOG4SHELL: dict[str, Any] = {
    "totalResults": 1,
    "vulnerabilities": [
        {
            "cve": {
                "id": "CVE-2021-44228",
                "published": "2021-12-10T10:15:09.143",
                "lastModified": "2023-11-07T03:39:23.157",
                "vulnStatus": "Analyzed",
                "descriptions": [
                    {"lang": "es", "value": "Las caracteristicas JNDI de Apache Log4j2..."},
                    {
                        "lang": "en",
                        "value": (
                            "Apache Log4j2 2.0-beta9 through 2.15.0 JNDI features used in "
                            "configuration do not protect against attacker controlled LDAP and "
                            "other JNDI related endpoints, allowing remote code execution."
                        ),
                    },
                ],
                "metrics": {
                    "cvssMetricV31": [
                        {
                            "source": "nvd@nist.gov",
                            "type": "Primary",
                            "cvssData": {
                                "version": "3.1",
                                "baseScore": 10.0,
                                "baseSeverity": "CRITICAL",
                                "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
                            },
                        }
                    ],
                    "cvssMetricV2": [
                        {
                            "source": "nvd@nist.gov",
                            "type": "Primary",
                            "cvssData": {
                                "version": "2.0",
                                "baseScore": 9.3,
                                "vectorString": "AV:N/AC:M/Au:N/C:C/I:C/A:C",
                            },
                            "baseSeverity": "HIGH",
                        }
                    ],
                },
                "references": [
                    {"url": "https://logging.apache.org/log4j/2.x/security.html", "source": "x"},
                    {"url": "https://www.cisa.gov/news-events/alerts", "source": "x"},
                ],
                "configurations": [
                    {
                        "nodes": [
                            {
                                "operator": "OR",
                                "cpeMatch": [
                                    {
                                        "vulnerable": True,
                                        "criteria": "cpe:2.3:a:apache:log4j:2.0:beta9:*:*:*:*:*:*",
                                    },
                                    {
                                        "vulnerable": True,
                                        "criteria": "cpe:2.3:a:apache:log4j:2.14.1:*:*:*:*:*:*:*",
                                    },
                                ],
                            }
                        ]
                    }
                ],
                "cisaExploitAdd": "2021-12-10",
                "cisaActionDue": "2021-12-24",
                "cisaVulnerabilityName": "Apache Log4j2 Remote Code Execution Vulnerability",
                "cisaRequiredAction": "Apply updates per vendor instructions.",
            }
        }
    ],
}


# -- NVD ---------------------------------------------------------------------


def test_nvd_parses_log4shell() -> None:
    stub = _StubHttp(get_result=(200, _NVD_LOG4SHELL))
    report = NvdSource("https://nvd.example/cves/2.0", _http(stub)).lookup("CVE-2021-44228")

    assert report.present is True
    assert report.status == "found"
    md = report.metadata
    assert md["cve_id"] == "CVE-2021-44228"
    # Prefers CVSS v3.1 over v2.
    assert md["cvss"]["version"] == "3.1"
    assert md["cvss"]["base_score"] == 10.0
    assert md["cvss"]["severity"] == "CRITICAL"
    assert md["cvss"]["vector"].startswith("CVSS:3.1/")
    assert "Log4j2" in md["description"]
    # R8: dates kept exactly as NVD gave them (ISO).
    assert md["published"] == "2021-12-10T10:15:09.143"
    assert md["last_modified"] == "2023-11-07T03:39:23.157"
    assert md["affected_products"] and all(c.startswith("cpe:2.3") for c in md["affected_products"])
    assert md["references"] == [
        "https://logging.apache.org/log4j/2.x/security.html",
        "https://www.cisa.gov/news-events/alerts",
    ]
    # CISA-KEV known-exploited flag surfaced.
    assert md["cisa_kev"]["known_exploited"] is True
    assert md["cisa_kev"]["cisa_exploit_add"] == "2021-12-10"
    assert md["cisa_kev"]["cisa_action_due"] == "2021-12-24"


def test_nvd_cvss_falls_back_v30_then_v2() -> None:
    only_v30 = {
        "totalResults": 1,
        "vulnerabilities": [
            {
                "cve": {
                    "id": "CVE-2020-0001",
                    "descriptions": [{"lang": "en", "value": "x"}],
                    "metrics": {
                        "cvssMetricV30": [{"cvssData": {"baseScore": 7.5, "baseSeverity": "HIGH"}}]
                    },
                }
            }
        ],
    }
    report = NvdSource("u", _http(_StubHttp(get_result=(200, only_v30)))).lookup("CVE-2020-0001")
    assert report.metadata["cvss"]["version"] == "3.0"

    only_v2 = {
        "totalResults": 1,
        "vulnerabilities": [
            {
                "cve": {
                    "id": "CVE-2005-0002",
                    "descriptions": [{"lang": "en", "value": "x"}],
                    "metrics": {
                        # v2 carries baseSeverity on the ENTRY, not inside cvssData.
                        "cvssMetricV2": [{"cvssData": {"baseScore": 5.0}, "baseSeverity": "MEDIUM"}]
                    },
                }
            }
        ],
    }
    report = NvdSource("u", _http(_StubHttp(get_result=(200, only_v2)))).lookup("CVE-2005-0002")
    assert report.metadata["cvss"]["version"] == "2.0"
    assert report.metadata["cvss"]["severity"] == "MEDIUM"
    assert report.metadata["cisa_kev"]["known_exploited"] is False


def test_nvd_unknown_cve_is_not_found() -> None:
    empty = {"totalResults": 0, "vulnerabilities": []}
    report = NvdSource("u", _http(_StubHttp(get_result=(200, empty)))).lookup("CVE-1999-9999")
    assert report.present is False
    assert report.status == "not_found"
    assert report.metadata == {}


def test_nvd_404_is_not_found() -> None:
    report = NvdSource("u", _http(_StubHttp(get_result=(404, None)))).lookup("CVE-1999-9999")
    assert report.present is False
    assert report.status == "not_found"


def test_nvd_api_key_rides_the_apikey_header_when_set() -> None:
    stub = _StubHttp(get_result=(200, _NVD_LOG4SHELL))
    NvdSource("u", _http(stub), api_key="dummy-nvd-key").lookup(  # pragma: allowlist secret
        "CVE-2021-44228"
    )  # pragma: allowlist secret
    _url, headers, _missing = stub.get_calls[0]
    assert headers == {"apiKey": "dummy-nvd-key"}  # pragma: allowlist secret

    stub2 = _StubHttp(get_result=(200, _NVD_LOG4SHELL))
    NvdSource("u", _http(stub2)).lookup("CVE-2021-44228")  # keyless
    assert stub2.get_calls[0][1] is None


# -- OTX / VirusTotal context ------------------------------------------------


def test_otx_cve_parses_pulses() -> None:
    payload = {
        "pulse_info": {
            "pulses": [
                {
                    "name": "Log4Shell exploitation",
                    "adversary": "APT-X",
                    "malware_families": ["Mirai", {"display_name": "Kinsing"}],
                },
                {"name": "CVE-2021-44228 scanning"},
            ]
        },
        "references": ["https://example.test/report"],
    }
    report = OtxCveSource("https://otx.example", _http(_StubHttp(get_result=(200, payload))), "K")
    result = report.lookup("CVE-2021-44228")
    assert result.present is True
    assert result.status == "pulses_found"
    assert result.metadata["pulse_count"] == 2
    assert "Mirai" in result.metadata["malware_families"]
    assert "Kinsing" in result.metadata["malware_families"]
    assert result.metadata["adversaries"] == ["APT-X"]
    assert result.metadata["references"] == ["https://example.test/report"]


def test_otx_cve_no_pulses_is_not_found() -> None:
    payload = {"pulse_info": {"pulses": []}}
    result = OtxCveSource("u", _http(_StubHttp(get_result=(200, payload))), "K").lookup(
        "CVE-2021-1"
    )
    assert result.present is False
    assert result.status == "no_pulses"


def test_otx_cve_404_is_not_found() -> None:
    result = OtxCveSource("u", _http(_StubHttp(get_result=(404, None))), "K").lookup("CVE-2021-1")
    assert result.present is False
    assert result.status == "not_found"


def test_otx_cve_requires_key() -> None:
    with pytest.raises(DataSourceError):
        OtxCveSource("u", _http(_StubHttp()), None).lookup("CVE-2021-44228")


def test_virustotal_cve_parses_collection() -> None:
    payload = {
        "data": {
            "attributes": {
                "name": "Log4Shell",
                "description": "A collection about CVE-2021-44228.",
                "creation_date": 1639000000,
                "last_modification_date": 1700000000,
                "files_count": 42,
                "references_count": 7,
            }
        }
    }
    src = VirusTotalCveSource(
        "https://vt.example/api/v3", _http(_StubHttp(get_result=(200, payload))), "K"
    )
    result = src.lookup("CVE-2021-44228")
    assert result.present is True
    assert result.metadata["description"].startswith("A collection")
    assert result.metadata["related_counts"] == {"files_count": 42, "references_count": 7}


def test_virustotal_cve_404_is_not_found() -> None:
    src = VirusTotalCveSource("u", _http(_StubHttp(get_result=(404, None))), "K")
    result = src.lookup("CVE-1999-9999")
    assert result.present is False
    assert result.status == "not_found"


def test_virustotal_cve_requires_key() -> None:
    with pytest.raises(DataSourceError):
        VirusTotalCveSource("u", _http(_StubHttp()), None).lookup("CVE-2021-44228")


# -- MISP / OpenCTI dormant-by-default ---------------------------------------


def test_misp_unconfigured_is_not_configured_and_never_calls() -> None:
    stub = _StubHttp()
    report = MispCveSource(None, None, _http(stub)).lookup("CVE-2021-44228")
    assert report.configured is False
    assert report.present is False
    assert report.status == "not_configured"
    assert stub.post_calls == []  # no network call for a dormant source


def test_misp_configured_queries_and_reports() -> None:
    payload = {"response": {"Attribute": [{"event_id": 5, "value": "CVE-2021-44228"}]}}
    stub = _StubHttp(post_result=payload)
    report = MispCveSource("https://misp.example", "KEY", _http(stub)).lookup("CVE-2021-44228")
    assert report.configured is True
    assert report.present is True
    assert report.metadata["attribute_count"] == 1
    assert report.metadata["event_ids"] == ["5"]
    assert stub.post_calls  # it DID query once configured


def test_misp_redacts_key_on_error() -> None:
    stub = _StubHttp(post_result=DataSourceError("failed to read https://misp.example KEY=SEKRET"))
    with pytest.raises(DataSourceError) as excinfo:
        MispCveSource("https://misp.example", "SEKRET", _http(stub)).lookup("CVE-2021-44228")
    assert "SEKRET" not in str(excinfo.value)  # R7: the key never surfaces in an error


def test_opencti_unconfigured_is_not_configured_and_never_calls() -> None:
    stub = _StubHttp()
    report = OpenCtiCveSource(None, None, _http(stub)).lookup("CVE-2021-44228")
    assert report.configured is False
    assert report.status == "not_configured"
    assert stub.post_calls == []


def test_opencti_configured_queries_and_reports() -> None:
    payload = {
        "data": {
            "vulnerabilities": {
                "edges": [
                    {
                        "node": {
                            "name": "CVE-2021-44228",
                            "description": "Log4Shell",
                            "x_opencti_base_score": 10.0,
                            "x_opencti_base_severity": "CRITICAL",
                        }
                    }
                ]
            }
        }
    }
    stub = _StubHttp(post_result=payload)
    report = OpenCtiCveSource("https://octi.example", "TOK", _http(stub)).lookup("CVE-2021-44228")
    assert report.present is True
    assert report.metadata["base_score"] == 10.0
    assert report.metadata["base_severity"] == "CRITICAL"


def test_opencti_configured_no_match_is_not_found() -> None:
    stub = _StubHttp(post_result={"data": {"vulnerabilities": {"edges": []}}})
    report = OpenCtiCveSource("https://octi.example", "TOK", _http(stub)).lookup("CVE-2021-44228")
    assert report.present is False
    assert report.status == "not_found"


# -- serializer round-trip (what caching relies on) --------------------------


def test_cve_report_round_trips() -> None:
    report = CveReport(
        source="NVD",
        present=True,
        status="found",
        configured=True,
        metadata={"cvss": {"base_score": 10.0}, "affected_products": ["cpe:x"]},
    )
    restored = cve_report_from_dict(cve_report_to_dict(report))
    assert restored == report


def test_not_configured_round_trips() -> None:
    report = CveReport.not_configured("MISP", "dormant")
    restored = cve_report_from_dict(cve_report_to_dict(report))
    assert restored == report
    assert restored.configured is False
