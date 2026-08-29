"""Unit tests for indicator type detection.

Each supported indicator form must detect to the right :class:`IndicatorType` (and the right
OSINT routing kind), and anything that matches no supported form must become ``UNKNOWN`` — an
"unrecognized indicator" answer, never a wrong-type guess.
"""

from __future__ import annotations

import pytest

from modules.lookup.detect import IndicatorType, detect

# A public, well-known value — the EICAR test file's SHA-256 (not a secret, R7).
_EICAR_SHA256 = (
    "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"  # pragma: allowlist secret
)


@pytest.mark.parametrize(
    ("raw", "expected_type", "expected_detail"),
    [
        (
            "d41d8cd98f00b204e9800998ecf8427e",  # pragma: allowlist secret
            IndicatorType.FILE_HASH,
            "md5",
        ),  # pragma: allowlist secret
        (
            "da39a3ee5e6b4b0d3255bfef95601890afd80709",  # pragma: allowlist secret
            IndicatorType.FILE_HASH,
            "sha1",
        ),  # pragma: allowlist secret
        (_EICAR_SHA256, IndicatorType.FILE_HASH, "sha256"),
        ("8.8.8.8", IndicatorType.IP, "ipv4"),
        ("2001:4860:4860::8888", IndicatorType.IP, "ipv6"),
        ("example.com", IndicatorType.DOMAIN, "domain"),
        ("sub.evil-domain.co.uk", IndicatorType.DOMAIN, "domain"),
        ("https://malicious.example.com/path?x=1", IndicatorType.URL, "url"),
        ("0x" + "a" * 40, IndicatorType.ETH_ADDRESS, "evm-address"),
        ("0x" + "b" * 64, IndicatorType.ETH_TX, "evm-tx"),
        ("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa", IndicatorType.BTC_ADDRESS, "base58"),
        (
            "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq",  # pragma: allowlist secret
            IndicatorType.BTC_ADDRESS,
            "bech32",
        ),  # pragma: allowlist secret
    ],
)
def test_detect_maps_each_type(
    raw: str, expected_type: IndicatorType, expected_detail: str
) -> None:
    detected = detect(raw)
    assert detected.type is expected_type
    assert detected.detail == expected_detail
    assert detected.recognized is True


def test_detect_ip_routes_to_ip_osint_kind() -> None:
    assert detect("1.2.3.4").osint_kind == "ip"


def test_detect_domain_routes_to_domain_osint_kind() -> None:
    detected = detect("Example.COM.")
    assert detected.osint_kind == "domain"
    # domains are lower-cased and the trailing root dot stripped for a canonical value.
    assert detected.value == "example.com"


def test_detect_url_host_is_a_domain() -> None:
    detected = detect("http://tracker.bad.example/announce")
    assert detected.type is IndicatorType.URL
    assert detected.osint_kind == "domain"


def test_detect_url_host_is_an_ip() -> None:
    detected = detect("https://93.184.216.34:8443/x")
    assert detected.type is IndicatorType.URL
    assert detected.osint_kind == "ip"


def test_eth_address_beats_sha1_via_0x_prefix() -> None:
    # A bare 40-hex string is SHA-1; the 0x prefix is what makes it an EVM address.
    assert detect("a" * 40).type is IndicatorType.FILE_HASH
    assert detect("0x" + "a" * 40).type is IndicatorType.ETH_ADDRESS


def test_eth_address_is_lowercased() -> None:
    assert detect("0x" + "A" * 40).value == "0x" + "a" * 40


def test_bare_64_hex_is_sha256_not_a_txid_guess() -> None:
    # A BARE 64-hex value is read as SHA-256 (the explicit rule), never guessed as a BTC txid.
    assert detect("f" * 64).type is IndicatorType.FILE_HASH


def test_0x_prefixed_64_hex_is_an_eth_tx_not_an_address() -> None:
    # 0x + 64 hex is an EVM transaction hash; 0x + 40 hex is an EVM address. Distinct forms.
    assert detect("0x" + "c" * 64).type is IndicatorType.ETH_TX
    assert detect("0x" + "c" * 40).type is IndicatorType.ETH_ADDRESS


@pytest.mark.parametrize(
    ("raw", "expected_value"),
    [
        ("CVE-2021-44228", "CVE-2021-44228"),  # canonical
        ("cve-2021-44228", "CVE-2021-44228"),  # lower-case normalizes to upper
        ("  CVE-2014-0160  ", "CVE-2014-0160"),  # trimmed
        ("CVE-1999-0001", "CVE-1999-0001"),  # exactly 4-digit sequence
        ("CVE-2023-1234567", "CVE-2023-1234567"),  # long (7-digit) sequence
        ("Cve-2017-0144", "CVE-2017-0144"),  # mixed case
    ],
)
def test_detect_cve(raw: str, expected_value: str) -> None:
    detected = detect(raw)
    assert detected.type is IndicatorType.CVE
    assert detected.detail == "cve"
    assert detected.recognized is True
    assert detected.value == expected_value  # normalized to upper-case
    assert detected.osint_kind is None


@pytest.mark.parametrize(
    "raw",
    [
        "CVE-2021-123",  # sequence too short (< 4 digits)
        "CVE-21-44228",  # year not 4 digits
        "CVE-2021",  # missing the sequence
        "XVE-2021-44228",  # wrong prefix
        "CVE_2021_44228",  # underscores, not hyphens
        "log4shell",  # a name, not a CVE id
    ],
)
def test_non_cve_does_not_match_cve(raw: str) -> None:
    assert detect(raw).type is not IndicatorType.CVE


@pytest.mark.parametrize(
    "raw",
    [
        "",
        "   ",
        "not an indicator",
        "1",  # not a valid IP (inet_pton is strict)
        "10.0",  # dotted but not a hostname and not an IP
        "abcxyz",  # no dot, not a hash, not an address
        "g" * 32,  # 32 chars but not hex -> not a hash
        "zzzz://example.com",  # unsupported scheme
        "0x" + "a" * 39,  # 0x + 39 hex -> neither an EVM address nor a hash
        "http://localhost/x",  # a URL whose host is a bare label (not a routable IP/domain)
    ],
)
def test_unrecognized_is_never_a_wrong_type_guess(raw: str) -> None:
    detected = detect(raw)
    assert detected.type is IndicatorType.UNKNOWN
    assert detected.recognized is False


def test_whitespace_is_trimmed() -> None:
    assert detect("  8.8.4.4  ").type is IndicatorType.IP
