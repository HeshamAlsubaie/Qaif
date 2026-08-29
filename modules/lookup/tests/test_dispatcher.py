"""Unit tests for the IOC lookup dispatcher, with MOCKED sources.

These prove the dispatcher's contract without any network:

* type detection selects the right source FAMILY (hash->reputation, ip/domain->osint,
  wallet->crypto), and honours each source's own ``supports_*`` capability;
* the fan-out is genuinely PARALLEL (proven with a barrier that only clears if every source
  is in flight at once);
* per-source ISOLATION — one source raising or timing out becomes that source's error result
  and never sinks the others;
* READ-ONLY — only ``lookup`` / ``address_transactions`` / ``transaction`` are ever called; no
  submit/upload/report/scan path is touched, and no Triage source exists;
* every result is stamped as an EXTERNAL-SOURCE CLAIM, not confirmed evidence;
* R7 — API keys never appear in an error message or a payload.
"""

from __future__ import annotations

import threading
from decimal import Decimal
from unittest.mock import MagicMock

from modules.analysis.classifier.sources import SourceFamily, SourceReport
from modules.analysis.crypto.datasource import NormalizedTx, TxIO
from modules.analysis.osint.redact import REDACTION_PLACEHOLDER
from modules.analysis.osint.sources import OsintObservation
from modules.lookup import (
    EXTERNAL_CLAIM_TIER,
    STATUS_ERROR,
    STATUS_NOT_CONFIGURED,
    STATUS_NOT_FOUND,
    STATUS_OK,
    IndicatorType,
    IocLookupDispatcher,
)
from modules.lookup.cve import CveReport

# The EICAR test file's SHA-256 (public knowledge, not a secret — R7).
_EICAR_SHA256 = (
    "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"  # pragma: allowlist secret
)


class _ForbiddenMixin:
    """Attaches submit/upload/report/scan spies so a test can prove none was ever called."""

    def _install_forbidden(self, name: str) -> None:
        self.submit = MagicMock(name=f"{name}.submit")
        self.upload = MagicMock(name=f"{name}.upload")
        self.report = MagicMock(name=f"{name}.report")
        self.scan = MagicMock(name=f"{name}.scan")

    def assert_read_only(self) -> None:
        self.submit.assert_not_called()
        self.upload.assert_not_called()
        self.report.assert_not_called()
        self.scan.assert_not_called()


class ReputationSpy(_ForbiddenMixin):
    def __init__(
        self,
        name: str,
        *,
        report: SourceReport | None = None,
        raises: Exception | None = None,
    ) -> None:
        self.source_name = name
        self._report = report
        self._raises = raises
        self.lookups: list[str] = []
        self._install_forbidden(name)

    def lookup(self, file_hash: str) -> SourceReport:
        self.lookups.append(file_hash)
        if self._raises is not None:
            raise self._raises
        if self._report is not None:
            return self._report
        return SourceReport(source=self.source_name, present=True, status="ok")


class OsintSpy(_ForbiddenMixin):
    def __init__(
        self,
        name: str,
        *,
        supports_ip: bool = True,
        supports_domain: bool = True,
        observation: OsintObservation | None = None,
        raises: Exception | None = None,
        barrier: threading.Barrier | None = None,
    ) -> None:
        self.source_name = name
        self.supports_ip = supports_ip
        self.supports_domain = supports_domain
        self._observation = observation
        self._raises = raises
        self._barrier = barrier
        self.lookups: list[tuple[str, str]] = []
        self._install_forbidden(name)

    def lookup(self, kind: str, value: str) -> OsintObservation:
        self.lookups.append((kind, value))
        if self._barrier is not None:
            self._barrier.wait(timeout=5)  # only clears if EVERY source is in flight at once
        if self._raises is not None:
            raise self._raises
        if self._observation is not None:
            return self._observation
        return OsintObservation(source=self.source_name, present=True, status="ok")


class WalletSpy(_ForbiddenMixin):
    def __init__(self, chain: str, *, txs: list[NormalizedTx] | None = None) -> None:
        self.chain = chain
        self._txs = txs or []
        self.address_calls: list[str] = []
        self.tx_calls: list[str] = []
        self._install_forbidden(chain)

    def address_transactions(self, address: str) -> list[NormalizedTx]:
        self.address_calls.append(address)
        return self._txs

    def transaction(self, txid: str) -> NormalizedTx:
        self.tx_calls.append(txid)
        return NormalizedTx(txid=txid, timestamp=None, inputs=(), outputs=(), chain=self.chain)


class CveSpy(_ForbiddenMixin):
    def __init__(
        self,
        name: str,
        *,
        family: str = "vulnerability",
        report: CveReport | None = None,
        raises: Exception | None = None,
    ) -> None:
        self.source_name = name
        self.family = family
        self._report = report
        self._raises = raises
        self.lookups: list[str] = []
        self._install_forbidden(name)

    def lookup(self, cve_id: str) -> CveReport:
        self.lookups.append(cve_id)
        if self._raises is not None:
            raise self._raises
        if self._report is not None:
            return self._report
        return CveReport(source=self.source_name, present=True, status="found")


def _tx() -> NormalizedTx:
    return NormalizedTx(
        txid="t1",
        timestamp=None,
        inputs=(TxIO(address="a", amount=Decimal("1.5")),),
        outputs=(TxIO(address="b", amount=Decimal("1.5")),),
        chain="bitcoin",
    )


# -- type detection selects the right source family --------------------------


def test_hash_dispatches_only_to_reputation_sources() -> None:
    mb = ReputationSpy("MalwareBazaar")
    vt = ReputationSpy("VirusTotal")
    osint = OsintSpy("Shodan")
    btc = WalletSpy("bitcoin")
    dispatcher = IocLookupDispatcher(
        reputation_sources=[mb, vt], osint_sources=[osint], bitcoin_source=btc
    )
    result = dispatcher.lookup(_EICAR_SHA256)
    assert result.detected_type == IndicatorType.FILE_HASH.value
    assert sorted(r.source for r in result.results) == ["MalwareBazaar", "VirusTotal"]
    assert mb.lookups == [_EICAR_SHA256] and vt.lookups == [_EICAR_SHA256]
    assert osint.lookups == [] and btc.address_calls == []  # never call the wrong family


def test_ip_dispatches_to_ip_capable_osint_sources() -> None:
    shodan = OsintSpy("Shodan", supports_ip=True)
    abuse = OsintSpy("AbuseIPDB", supports_ip=True, supports_domain=False)
    dispatcher = IocLookupDispatcher(osint_sources=[shodan, abuse])
    result = dispatcher.lookup("8.8.8.8")
    assert {r.source for r in result.results} == {"Shodan", "AbuseIPDB"}
    assert shodan.lookups == [("ip", "8.8.8.8")]
    assert abuse.lookups == [("ip", "8.8.8.8")]


def test_domain_skips_ip_only_sources() -> None:
    # A source is queried ONLY for a type its own capability supports (VT hash-only is analogous
    # to IPQS/AbuseIPDB being IP-only): a domain must not reach an IP-only source.
    shodan = OsintSpy("Shodan", supports_domain=True)
    otx = OsintSpy("OTX", supports_domain=True)
    ipqs = OsintSpy("IPQualityScore", supports_ip=True, supports_domain=False)
    dispatcher = IocLookupDispatcher(osint_sources=[shodan, otx, ipqs])
    result = dispatcher.lookup("evil.example.com")
    assert {r.source for r in result.results} == {"Shodan", "OTX"}
    assert ipqs.lookups == []  # the IP-only source is not called for a domain


def test_url_extracts_host_and_dispatches_domain_sources() -> None:
    shodan = OsintSpy("Shodan", supports_domain=True)
    dispatcher = IocLookupDispatcher(osint_sources=[shodan])
    result = dispatcher.lookup("https://phish.example.org/login")
    assert result.detected_type == IndicatorType.URL.value
    assert shodan.lookups == [("domain", "phish.example.org")]
    assert result.results[0].queried_value == "phish.example.org"
    assert result.note is not None and "phish.example.org" in result.note


def test_url_result_is_labelled_resolved_from_url() -> None:
    shodan = OsintSpy("Shodan", supports_domain=True)
    dispatcher = IocLookupDispatcher(osint_sources=[shodan])
    result = dispatcher.lookup("http://tracker.bad.example/announce")
    label = result.results[0].resolved_from
    assert label is not None and "resolved from URL -> domain" in label
    # A non-URL lookup carries no resolved_from provenance.
    plain = IocLookupDispatcher(osint_sources=[OsintSpy("Shodan", supports_domain=True)]).lookup(
        "bad.example"
    )
    assert plain.results[0].resolved_from is None


def test_auto_detected_eth_tx_hash_routes_to_transaction() -> None:
    evm = WalletSpy("ethereum")
    dispatcher = IocLookupDispatcher(evm_source=evm)
    txid = "0x" + "d" * 64
    result = dispatcher.lookup(txid)
    assert result.detected_type == IndicatorType.ETH_TX.value
    assert evm.tx_calls == [txid]  # transaction(), not address_transactions()
    assert evm.address_calls == []


def test_eth_address_dispatches_to_evm_source() -> None:
    evm = WalletSpy("ethereum")
    btc = WalletSpy("bitcoin")
    dispatcher = IocLookupDispatcher(evm_source=evm, bitcoin_source=btc)
    result = dispatcher.lookup("0x" + "a" * 40)
    assert [r.source for r in result.results] == ["ethereum"]
    assert evm.address_calls == ["0x" + "a" * 40]
    assert btc.address_calls == []


def test_btc_address_dispatches_to_bitcoin_source() -> None:
    btc = WalletSpy("bitcoin", txs=[_tx()])
    dispatcher = IocLookupDispatcher(bitcoin_source=btc)
    result = dispatcher.lookup("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa")
    assert result.results[0].source == "bitcoin"
    assert result.results[0].status == STATUS_OK
    assert result.results[0].payload is not None
    assert result.results[0].payload["transaction_count"] == 1


def test_crypto_empty_history_is_not_found() -> None:
    btc = WalletSpy("bitcoin", txs=[])
    dispatcher = IocLookupDispatcher(bitcoin_source=btc)
    result = dispatcher.lookup("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa")
    assert result.results[0].status == STATUS_NOT_FOUND


def test_unrecognized_indicator_queries_nothing() -> None:
    mb = ReputationSpy("MalwareBazaar")
    dispatcher = IocLookupDispatcher(reputation_sources=[mb])
    result = dispatcher.lookup("this is not an indicator")
    assert result.recognized is False
    assert result.results == ()
    assert result.note is not None and "unrecognized" in result.note.lower()
    assert mb.lookups == []


# -- CVE: a new artifact type, same architecture -----------------------------


def test_cve_dispatches_to_cve_sources_only() -> None:
    nvd = CveSpy("NVD")
    otx = CveSpy("OTX", family="osint")
    misp = CveSpy("MISP", family="cti", report=CveReport.not_configured("MISP", "dormant"))
    rep = ReputationSpy("VirusTotal")
    dispatcher = IocLookupDispatcher(cve_sources=[nvd, otx, misp], reputation_sources=[rep])

    result = dispatcher.lookup("cve-2021-44228")  # lower-case input

    assert result.detected_type == IndicatorType.CVE.value
    assert {r.source for r in result.results} == {"NVD", "OTX", "MISP"}
    # Normalized to upper-case before it reaches the sources.
    assert nvd.lookups == ["CVE-2021-44228"]
    assert rep.lookups == []  # the wrong family is never queried for a CVE
    # Each source keeps its own family grouping in the unified envelope.
    assert {r.source: r.family for r in result.results} == {
        "NVD": "vulnerability",
        "OTX": "osint",
        "MISP": "cti",
    }
    for spy in (nvd, otx, misp):
        spy.assert_read_only()


def test_cve_dormant_source_maps_to_not_configured() -> None:
    misp = CveSpy("MISP", family="cti", report=CveReport.not_configured("MISP", "dormant"))
    dispatcher = IocLookupDispatcher(cve_sources=[misp])
    result = dispatcher.lookup("CVE-2021-44228")
    r = result.results[0]
    assert r.status == STATUS_NOT_CONFIGURED  # honest "not wired up", never an error
    assert r.payload is not None and r.payload["configured"] is False
    # Still an external-source claim, never a confirmed QAIF fact.
    assert r.tier == EXTERNAL_CLAIM_TIER and r.confirmed is False


def test_cve_present_false_is_not_found() -> None:
    nvd = CveSpy("NVD", report=CveReport(source="NVD", present=False, status="not_found"))
    dispatcher = IocLookupDispatcher(cve_sources=[nvd])
    assert dispatcher.lookup("CVE-1999-9999").results[0].status == STATUS_NOT_FOUND


def test_cve_one_source_raising_does_not_sink_the_others() -> None:
    nvd = CveSpy("NVD", raises=RuntimeError("nvd boom"))
    otx = CveSpy("OTX", family="osint")
    misp = CveSpy("MISP", family="cti", report=CveReport.not_configured("MISP", "dormant"))
    dispatcher = IocLookupDispatcher(cve_sources=[nvd, otx, misp])

    result = dispatcher.lookup("CVE-2021-44228")

    by_source = {r.source: r for r in result.results}
    assert by_source["NVD"].status == STATUS_ERROR
    assert by_source["NVD"].error is not None and "boom" in by_source["NVD"].error
    # The authoritative source erroring never sinks the context or the dormant sources.
    assert by_source["OTX"].status == STATUS_OK
    assert by_source["MISP"].status == STATUS_NOT_CONFIGURED


# -- present vs not-found -----------------------------------------------------


def test_present_false_maps_to_not_found() -> None:
    mb = ReputationSpy(
        "MalwareBazaar", report=SourceReport(source="MalwareBazaar", present=False, status="miss")
    )
    dispatcher = IocLookupDispatcher(reputation_sources=[mb])
    result = dispatcher.lookup(_EICAR_SHA256)
    assert result.results[0].status == STATUS_NOT_FOUND


# -- parallel fan-out --------------------------------------------------------


def test_fan_out_is_parallel() -> None:
    # A Barrier(4) only clears when all four sources are simultaneously inside lookup(); if the
    # dispatcher ran them serially, wait() would time out and every result would be an error.
    barrier = threading.Barrier(4)
    sources = [OsintSpy(f"S{i}", supports_ip=True, barrier=barrier) for i in range(4)]
    dispatcher = IocLookupDispatcher(osint_sources=sources, max_workers=4)
    result = dispatcher.lookup("9.9.9.9")
    assert len(result.results) == 4
    assert all(r.status == STATUS_OK for r in result.results), (
        "sources did not run concurrently (barrier timed out)"
    )


# -- per-source error isolation ----------------------------------------------


def test_one_source_raising_does_not_sink_the_others() -> None:
    good = OsintSpy("Shodan", supports_ip=True)
    boom = OsintSpy("OTX", supports_ip=True, raises=RuntimeError("boom"))
    other = OsintSpy("AbuseIPDB", supports_ip=True)
    dispatcher = IocLookupDispatcher(osint_sources=[good, boom, other])
    result = dispatcher.lookup("8.8.8.8")

    by_source = {r.source: r for r in result.results}
    assert by_source["OTX"].status == STATUS_ERROR
    assert by_source["OTX"].error is not None and "boom" in by_source["OTX"].error
    assert by_source["OTX"].payload is None
    # The other two still returned successfully — isolation held.
    assert by_source["Shodan"].status == STATUS_OK
    assert by_source["AbuseIPDB"].status == STATUS_OK


def test_timeout_style_failure_is_isolated() -> None:
    good = OsintSpy("Shodan", supports_ip=True)
    slow = OsintSpy("OTX", supports_ip=True, raises=TimeoutError("read timed out"))
    dispatcher = IocLookupDispatcher(osint_sources=[good, slow])
    result = dispatcher.lookup("8.8.8.8")
    by_source = {r.source: r for r in result.results}
    assert by_source["OTX"].status == STATUS_ERROR
    assert by_source["Shodan"].status == STATUS_OK


# -- read-only ---------------------------------------------------------------


def test_read_only_never_touches_a_submit_path() -> None:
    mb = ReputationSpy("MalwareBazaar")
    vt = ReputationSpy("VirusTotal")
    shodan = OsintSpy("Shodan", supports_ip=True)
    btc = WalletSpy("bitcoin")
    evm = WalletSpy("ethereum")
    dispatcher = IocLookupDispatcher(
        reputation_sources=[mb, vt], osint_sources=[shodan], bitcoin_source=btc, evm_source=evm
    )
    dispatcher.lookup(_EICAR_SHA256)
    dispatcher.lookup("8.8.8.8")
    dispatcher.lookup("0x" + "b" * 40)
    dispatcher.lookup("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa")
    for spy in (mb, vt, shodan, btc, evm):
        spy.assert_read_only()


def test_no_triage_source_is_present() -> None:
    shodan = OsintSpy("Shodan", supports_ip=True)
    dispatcher = IocLookupDispatcher(osint_sources=[shodan])
    result = dispatcher.lookup("8.8.8.8")
    assert all("triage" not in r.source.lower() for r in result.results)


# -- external-source claim tier ----------------------------------------------


def test_every_result_is_marked_external_claim() -> None:
    mb = ReputationSpy("MalwareBazaar")
    vt = ReputationSpy("VirusTotal")
    dispatcher = IocLookupDispatcher(reputation_sources=[mb, vt])
    result = dispatcher.lookup(_EICAR_SHA256)
    assert result.results  # sanity
    for r in result.results:
        assert r.tier == EXTERNAL_CLAIM_TIER
        assert r.confirmed is False
        as_dict = r.to_dict()
        assert as_dict["tier"] == EXTERNAL_CLAIM_TIER
        assert as_dict["confirmed"] is False


def test_envelope_and_per_source_carry_timing() -> None:
    shodan = OsintSpy("Shodan", supports_ip=True)
    dispatcher = IocLookupDispatcher(osint_sources=[shodan])
    result = dispatcher.lookup("8.8.8.8")
    assert result.elapsed_ms >= 0.0
    assert result.results[0].elapsed_ms >= 0.0
    as_dict = result.to_dict()
    assert "elapsed_ms" in as_dict
    assert "elapsed_ms" in as_dict["results"][0]
    assert "resolved_from" in as_dict["results"][0]


def test_result_envelope_serializes_to_json_safe_dict() -> None:
    mb = ReputationSpy(
        "MalwareBazaar",
        report=SourceReport(
            source="MalwareBazaar",
            present=True,
            status="ok",
            families=(SourceFamily(name="Emotet", source="MalwareBazaar", basis="signature"),),
        ),
    )
    dispatcher = IocLookupDispatcher(reputation_sources=[mb])
    payload = dispatcher.lookup(_EICAR_SHA256).to_dict()
    assert payload["detected_type"] == IndicatorType.FILE_HASH.value
    assert payload["results"][0]["payload"]["families"][0]["name"] == "Emotet"
    assert payload["results"][0]["source"] == "MalwareBazaar"


# -- R7: no key leaks --------------------------------------------------------


def test_api_key_is_redacted_from_an_error_message() -> None:
    secret = "SECRETKEY-abc123"  # pragma: allowlist secret
    boom = OsintSpy(
        "Etherscan-like",
        supports_ip=True,
        raises=RuntimeError(f"failed to read https://api/x?apikey={secret}"),
    )
    dispatcher = IocLookupDispatcher(osint_sources=[boom], redact_keys=[secret])
    result = dispatcher.lookup("8.8.8.8")
    err = result.results[0].error
    assert err is not None
    assert secret not in err
    assert REDACTION_PLACEHOLDER in err


def test_api_key_is_redacted_from_a_payload() -> None:
    secret = "SECRETKEY-xyz789"  # pragma: allowlist secret
    obs = OsintObservation(
        source="Shodan", present=True, status="ok", metadata={"leaked": f"key={secret}"}
    )
    shodan = OsintSpy("Shodan", supports_ip=True, observation=obs)
    dispatcher = IocLookupDispatcher(osint_sources=[shodan], redact_keys=[secret])
    result = dispatcher.lookup("8.8.8.8")
    payload = result.results[0].payload
    assert payload is not None
    assert secret not in payload["metadata"]["leaked"]
    assert REDACTION_PLACEHOLDER in payload["metadata"]["leaked"]


def test_clean_payload_is_returned_unchanged_when_keys_present() -> None:
    # redact_keys set, but no key appears in the payload -> the original object is returned.
    shodan = OsintSpy("Shodan", supports_ip=True)
    dispatcher = IocLookupDispatcher(osint_sources=[shodan], redact_keys=["unused-key"])
    result = dispatcher.lookup("8.8.8.8")
    assert result.results[0].status == STATUS_OK
    assert result.results[0].payload is not None


# -- type override -----------------------------------------------------------


def test_override_routes_a_txid_to_the_evm_transaction_lookup() -> None:
    evm = WalletSpy("ethereum")
    dispatcher = IocLookupDispatcher(evm_source=evm)
    txid = "0x" + "c" * 64
    result = dispatcher.lookup(txid, type_override=IndicatorType.ETH_TX)
    assert evm.tx_calls == [txid]
    assert result.results[0].payload is not None
    assert result.results[0].payload["transaction"]["txid"] == txid


def test_override_routes_a_hash_shaped_value_to_a_btc_transaction() -> None:
    btc = WalletSpy("bitcoin")
    dispatcher = IocLookupDispatcher(bitcoin_source=btc)
    txid = "d" * 64
    result = dispatcher.lookup(txid, type_override=IndicatorType.BTC_TX)
    assert btc.tx_calls == [txid]
    assert result.results[0].status == STATUS_OK


def test_override_forces_ip_routing() -> None:
    shodan = OsintSpy("Shodan", supports_ip=True)
    dispatcher = IocLookupDispatcher(osint_sources=[shodan])
    result = dispatcher.lookup("8.8.8.8", type_override=IndicatorType.IP)
    assert shodan.lookups == [("ip", "8.8.8.8")]
    assert result.detected_type == IndicatorType.IP.value


def test_override_forces_domain_routing() -> None:
    shodan = OsintSpy("Shodan", supports_domain=True)
    dispatcher = IocLookupDispatcher(osint_sources=[shodan])
    result = dispatcher.lookup("example.com", type_override=IndicatorType.DOMAIN)
    assert shodan.lookups == [("domain", "example.com")]
    assert result.detected_type == IndicatorType.DOMAIN.value


def test_override_url_reuses_the_parsed_host() -> None:
    shodan = OsintSpy("Shodan", supports_domain=True)
    dispatcher = IocLookupDispatcher(osint_sources=[shodan])
    result = dispatcher.lookup("https://bad.example.net/x", type_override=IndicatorType.URL)
    assert shodan.lookups == [("domain", "bad.example.net")]
    assert result.note is not None and "bad.example.net" in result.note


def test_override_url_on_a_non_url_is_unroutable() -> None:
    shodan = OsintSpy("Shodan", supports_domain=True)
    dispatcher = IocLookupDispatcher(osint_sources=[shodan])
    result = dispatcher.lookup("not-a-url", type_override=IndicatorType.URL)
    assert result.results == ()
    assert result.note is not None and "could not be routed" in result.note
    assert shodan.lookups == []


def test_result_exposes_sources_with_data_and_errors() -> None:
    good = OsintSpy("Shodan", supports_ip=True)
    boom = OsintSpy("OTX", supports_ip=True, raises=RuntimeError("down"))
    dispatcher = IocLookupDispatcher(osint_sources=[good, boom])
    result = dispatcher.lookup("8.8.8.8")
    assert result.sources_with_data == ["Shodan"]
    assert result.errors and "down" in result.errors[0]


def test_missing_crypto_source_yields_no_results() -> None:
    # No bitcoin source injected: a BTC address is recognized but has no configured source.
    dispatcher = IocLookupDispatcher()
    result = dispatcher.lookup("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa")
    assert result.recognized is True
    assert result.results == ()
    assert result.note is not None and "no configured source" in result.note


def test_missing_crypto_source_for_a_tx_override_yields_no_results() -> None:
    dispatcher = IocLookupDispatcher()  # no evm source injected
    result = dispatcher.lookup("0x" + "e" * 64, type_override=IndicatorType.ETH_TX)
    assert result.recognized is True
    assert result.results == ()
