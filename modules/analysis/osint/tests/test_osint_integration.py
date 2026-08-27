"""Real-API integration tests for the OSINT module, co-located under the module.

These are deliberately co-located so ``pytest modules/analysis/osint -m integration`` collects
and runs them (the module-scoped command), while ``pytest -m integration`` still collects them
globally via ``testpaths`` in ``pyproject.toml``. Each makes REAL calls to the live Shodan /
AlienVault OTX / AbuseIPDB / IPQualityScore APIs and is deselected by default
(``-m 'not integration'``), so a normal ``make test`` run never touches the network.

They skip (never fail) when the required API key is absent or the source is unreachable /
throttled — so a checkout without secrets (or a sandbox with blocked egress) stays green, while
a run with real keys and open egress exercises the live contract.

The reference IP is a well-known PUBLIC value (Google Public DNS ``8.8.8.8`` by default,
overridable via ``OSINT_IT_PUBLIC_IP``) — chosen because it is universally routable and safe to
look up. IPQualityScore may report credits-exhausted on a fresh account; per the module's design
that is a VALID passing outcome (the "unavailable (credits)" limitation path firing live), not a
skip — this file asserts exactly that when it happens.
"""

from __future__ import annotations

import os
import urllib.error
from pathlib import Path

import pytest

from core.contracts import EntityType
from core.evidence.view import EvidenceView
from modules.analysis.crypto.errors import DataSourceError
from modules.analysis.crypto.http import JsonHttpClient, RateLimiter
from modules.analysis.osint import (
    AbuseIpdbSource,
    IpQualityScoreSource,
    OsintConfig,
    OsintModule,
    OtxSource,
    ShodanSource,
)

_UNREACHABLE = (urllib.error.URLError, OSError, DataSourceError)

# A well-known PUBLIC IP (Google Public DNS). Overridable, but the default is safe and routable.
_PUBLIC_IP = os.environ.get("OSINT_IT_PUBLIC_IP", "8.8.8.8")


def _http() -> JsonHttpClient:
    config = OsintConfig()
    return JsonHttpClient(config.timeout_seconds, RateLimiter(config.min_interval_seconds))


@pytest.mark.integration
def test_integration_shodan_host(tmp_path: Path) -> None:
    """A real public IP: Shodan returns host info (open ports / services) via a credit-free read."""
    key = os.environ.get("SHODAN_API_KEY")
    if not key:
        pytest.skip("set SHODAN_API_KEY to run the live Shodan test")
    source = ShodanSource(OsintConfig().shodan_url, _http(), key)
    try:
        obs = source.lookup("ip", _PUBLIC_IP)
    except _UNREACHABLE as exc:
        pytest.skip(f"shodan unreachable/unauthorized: {exc}")
    assert obs.status in {"host_found", "no_host_data"}
    print(f"\n[live Shodan] {_PUBLIC_IP} status={obs.status} services={len(obs.services)}")  # noqa: T201


@pytest.mark.integration
def test_integration_otx_authenticated(tmp_path: Path) -> None:
    """A real public IP: OTX returns (authenticated) general data — a decisive present/absent."""
    key = os.environ.get("OTX_API_KEY")
    if not key:
        pytest.skip("set OTX_API_KEY to run the live OTX test")
    source = OtxSource(OsintConfig().otx_url, _http(), key)
    try:
        obs = source.lookup("ip", _PUBLIC_IP)
    except _UNREACHABLE as exc:
        pytest.skip(f"otx unreachable/unauthorized: {exc}")
    # The X-OTX-API-KEY header authenticated the request; the pulse count is a real answer.
    assert obs.status in {"pulses_found", "no_pulses", "not_found"}
    print(f"\n[live OTX] {_PUBLIC_IP} status={obs.status} assoc={len(obs.associations)}")  # noqa: T201


@pytest.mark.integration
def test_integration_abuseipdb_check(tmp_path: Path) -> None:
    """A real public IP: AbuseIPDB /check returns a score/metadata (never reporter PII)."""
    key = os.environ.get("ABUSEIPDB_API_KEY")
    if not key:
        pytest.skip("set ABUSEIPDB_API_KEY to run the live AbuseIPDB test")
    config = OsintConfig()
    source = AbuseIpdbSource(config.abuseipdb_url, _http(), key, config.abuseipdb_max_age_days)
    try:
        obs = source.lookup("ip", _PUBLIC_IP)
    except _UNREACHABLE as exc:
        pytest.skip(f"abuseipdb unreachable/unauthorized: {exc}")
    assert obs.status in {"checked", "tier_limited"}
    print(f"\n[live AbuseIPDB] {_PUBLIC_IP} status={obs.status} rep={obs.reputation}")  # noqa: T201


@pytest.mark.integration
def test_integration_ipqs_success_or_credits_exhausted(tmp_path: Path) -> None:
    """A real public IP: IPQS either parses data (success=true) OR fires the credits path live.

    On a fresh account IPQS often answers HTTP 200 with ``success=false`` (exhausted credits).
    Per the module's design that is a VALID passing outcome — the "unavailable" limitation path —
    so this test asserts EITHER parsed data OR that limitation, never treating success=false as a
    crash or a skip.
    """
    key = os.environ.get("IPQUALITYSCORE_API_KEY")
    if not key:
        pytest.skip("set IPQUALITYSCORE_API_KEY to run the live IPQualityScore test")
    source = IpQualityScoreSource(OsintConfig().ipqualityscore_url, _http(), key)
    try:
        obs = source.lookup("ip", _PUBLIC_IP)
    except _UNREACHABLE as exc:
        pytest.skip(f"ipqualityscore unreachable: {exc}")
    if obs.present:
        assert obs.status == "success"
    else:
        # success=false handled as a visible limitation, not a crash — a valid live outcome.
        assert obs.status == "unavailable" and obs.limitation
    print(f"\n[live IPQS] {_PUBLIC_IP} present={obs.present} status={obs.status}")  # noqa: T201


@pytest.mark.integration
def test_integration_full_module_enriches_public_ip(tmp_path: Path) -> None:
    """End-to-end: with whatever keys are set, the module enriches a public IP and stays valid.

    Requires at least one key; skips only if NONE are set. Any source without a key (or that is
    unreachable) surfaces as an explicit error/finding — the module still returns a valid,
    contract-conforming result built from whatever sources answered.
    """
    keys = {
        k: os.environ.get(k)
        for k in ("SHODAN_API_KEY", "OTX_API_KEY", "ABUSEIPDB_API_KEY", "IPQUALITYSCORE_API_KEY")
    }
    if not any(keys.values()):
        pytest.skip("set at least one OSINT API key to run the live end-to-end module test")
    ref = tmp_path / "ref.txt"
    ref.write_text(_PUBLIC_IP, encoding="utf-8")
    evidence = EvidenceView(
        evidence_id="EV-IT-OS",
        sha256="a" * 64,
        copy_path=ref,
        original_filename="ref.txt",
        evidence_type="ip",
        size_bytes=ref.stat().st_size,
    )
    module = OsintModule(OsintConfig(cache_dir=tmp_path / "cache"))
    result = module.analyze(evidence, tmp_path)
    indicator = next(e for e in result.entities if e.entity_type is EntityType.IP)
    assert indicator.value == _PUBLIC_IP
    assert indicator.attributes["consulted_sources"], "at least one source was consulted"
    # Whatever answered, the result is contract-valid and every finding is probabilistic.
    assert all(f.output_type == "probabilistic" for f in result.findings)
    print(  # noqa: T201
        f"\n[live module] {_PUBLIC_IP} sources_with_data="
        f"{indicator.attributes['sources_with_data']} errors={[e.message for e in result.errors]}"
    )
