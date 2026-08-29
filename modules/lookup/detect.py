"""Indicator type detection — the front door of the case-independent IOC lookup.

Given a raw indicator string, decide *what kind of thing it is* — a file hash, an IP,
a domain, a URL, or a cryptocurrency address — so the dispatcher can fan out only to the
sources that can actually answer for that kind. Detection is deliberately conservative:
when a string does not confidently match a supported form it becomes
:data:`IndicatorType.UNKNOWN` (an "unrecognized indicator" result upstream) rather than a
wrong-type guess. A wrong guess here would send an IP to a hash source and manufacture a
misleading "not found" — worse than an honest "unrecognized".

Ordering matters and is intentional (the first confident match wins):

0. **CVE** — a ``CVE-YYYY-NNNN+`` id. Tested FIRST because it is unambiguous: the ``CVE-``
   prefix collides with no other indicator form, so it can never be mistaken for a hash, host,
   or address. Normalized to upper-case (``cve-2021-44228`` -> ``CVE-2021-44228``).
1. **URL** — anything carrying a ``scheme://host`` shape (a URL contains a host, so it must
   be tested before bare domain/IP).
2. **EVM transaction hash** — ``0x`` + 64 hex. Unambiguous (a ``0x`` + 40-hex value is an EVM
   *address*, not a tx), so it is auto-detected and routed to ``transaction()``.
3. **EVM address** — ``0x`` + 40 hex. Tested before file hashes because a bare 40-hex string
   is a SHA-1 digest; the ``0x`` prefix is what disambiguates an Ethereum address from SHA-1.
4. **File hash** — 32 (MD5), 40 (SHA-1), or 64 (SHA-256) hex characters. A BARE 64-hex value
   is read as SHA-256, never silently as a Bitcoin transaction id: the two forms are
   shape-identical, so a BTC txid must be requested with an explicit type override.
5. **IP** — IPv4/IPv6, validated with :func:`socket.inet_pton` (strict; ``"1"`` is not an IP).
6. **Bitcoin address** — base58 (``1``/``3`` legacy/P2SH) or bech32 (``bc1`` segwit/taproot).
7. **Domain** — a dotted hostname whose final label is alphabetic.

The final source lookup validates each value further (a malformed BTC address simply returns
"not found" from the explorer), so detection only needs to be confident enough to route.
"""

from __future__ import annotations

import re
import socket
from dataclasses import dataclass
from enum import StrEnum
from urllib.parse import urlsplit

from modules.analysis.osint.sources import IndicatorKind


class IndicatorType(StrEnum):
    """The indicator kinds the dispatcher can route. ``UNKNOWN`` is the honest fallback."""

    FILE_HASH = "file_hash"
    IP = "ip"
    DOMAIN = "domain"
    URL = "url"
    ETH_ADDRESS = "eth_address"
    BTC_ADDRESS = "btc_address"
    ETH_TX = "eth_tx"
    BTC_TX = "btc_tx"
    CVE = "cve"
    UNKNOWN = "unknown"


@dataclass(frozen=True)
class DetectedIndicator:
    """The outcome of detection: what the indicator is, plus routing detail.

    ``value`` is the cleaned indicator (trimmed; domains/URL-scheme lower-cased). ``detail``
    is a short provenance token for the report (``"sha256"``, ``"ipv4"``, ``"bech32"`` …).
    ``osint_kind`` is ``"ip"`` or ``"domain"`` for the indicator kinds the OSINT clients key
    on, and ``None`` otherwise — it is what a URL's extracted host resolves to as well.
    """

    raw: str
    value: str
    type: IndicatorType
    detail: str
    osint_kind: IndicatorKind | None = None

    @property
    def recognized(self) -> bool:
        """True unless the indicator could not be confidently typed."""
        return self.type is not IndicatorType.UNKNOWN


# Hex-length -> file-hash algorithm. A value of any other hex length is not a usable hash.
_HASH_ALGORITHMS = {32: "md5", 40: "sha1", 64: "sha256"}

# A CVE id: CVE-<4-digit year>-<4+ digit sequence>. The sequence is >= 4 digits (it grew past 4
# in 2014), so `\d{4,}` — never a fixed 4. Case-insensitive on input; normalized to upper-case.
_CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$", re.IGNORECASE)
_HEX_RE = re.compile(r"^[0-9a-fA-F]+$")
_ETH_ADDRESS_RE = re.compile(r"^0x[0-9a-fA-F]{40}$")
_ETH_TX_RE = re.compile(r"^0x[0-9a-fA-F]{64}$")
# Base58 Bitcoin address (legacy P2PKH '1...' / P2SH '3...'); base58 excludes 0 O I l.
_BTC_BASE58_RE = re.compile(r"^[13][1-9A-HJ-NP-Za-km-z]{25,39}$")
# Bech32/bech32m SegWit address ('bc1...'), lower-case (the canonical wire form).
_BTC_BECH32_RE = re.compile(r"^bc1[0-9ac-hj-np-z]{6,87}$")
# A single DNS label: 1-63 chars, alphanumeric or hyphen, not starting/ending with a hyphen.
_DNS_LABEL_RE = re.compile(r"^(?!-)[A-Za-z0-9-]{1,63}(?<!-)$")
_URL_SCHEMES = frozenset({"http", "https", "ftp", "ftps"})


def detect(raw: str) -> DetectedIndicator:
    """Detect the type of *raw*, returning a :class:`DetectedIndicator`.

    Applies the ordered rules described in the module docstring; an empty string or any value
    that matches no supported form yields :data:`IndicatorType.UNKNOWN` — never a wrong-type
    guess. This function performs NO network I/O: it inspects the string's shape only.
    """
    value = raw.strip()
    if not value:
        return DetectedIndicator(raw, value, IndicatorType.UNKNOWN, "empty")

    # A CVE id is unambiguous (the "CVE-" prefix collides with nothing else), so it is matched
    # first and normalized to upper-case. It routes to the vulnerability sources (NVD + context).
    if _CVE_RE.match(value):
        return DetectedIndicator(raw, value.upper(), IndicatorType.CVE, "cve")

    url = _detect_url(raw, value)
    if url is not None:
        return url

    # A 0x-prefixed 64-hex value is an EVM transaction hash — unambiguous, and distinct from a
    # 0x + 40-hex EVM address. (A BARE 64-hex value stays a SHA-256 file hash: it is shape-
    # identical to a Bitcoin txid, so a BTC txid must be requested with an explicit override
    # rather than guessed.)
    if _ETH_TX_RE.match(value):
        return DetectedIndicator(raw, value.lower(), IndicatorType.ETH_TX, "evm-tx")

    if _ETH_ADDRESS_RE.match(value):
        return DetectedIndicator(raw, value.lower(), IndicatorType.ETH_ADDRESS, "evm-address")

    file_hash = _detect_file_hash(raw, value)
    if file_hash is not None:
        return file_hash

    ip = _detect_ip(raw, value)
    if ip is not None:
        return ip

    btc = _detect_btc_address(raw, value)
    if btc is not None:
        return btc

    if _is_domain(value):
        return DetectedIndicator(
            raw, value.lower().rstrip("."), IndicatorType.DOMAIN, "domain", osint_kind="domain"
        )

    return DetectedIndicator(raw, value, IndicatorType.UNKNOWN, "unrecognized")


def _detect_url(raw: str, value: str) -> DetectedIndicator | None:
    """Detect a ``scheme://host`` URL and record the host it should be dispatched on."""
    if "://" not in value:
        return None
    parts = urlsplit(value)
    if parts.scheme.lower() not in _URL_SCHEMES or not parts.hostname:
        return None
    host = parts.hostname
    # The URL's routing kind is that of its host: an IP-host URL dispatches to IP sources,
    # a domain-host URL to domain sources (no existing client does a NATIVE URL lookup).
    host_kind: IndicatorKind | None = "ip" if _ip_version(host) is not None else None
    if host_kind is None and _is_domain(host):
        host_kind = "domain"
    if host_kind is None:
        return None  # a URL whose host is neither an IP nor a valid domain is not routable
    return DetectedIndicator(raw, value, IndicatorType.URL, "url", osint_kind=host_kind)


def _detect_file_hash(raw: str, value: str) -> DetectedIndicator | None:
    algorithm = _HASH_ALGORITHMS.get(len(value))
    if algorithm is None or not _HEX_RE.match(value):
        return None
    return DetectedIndicator(raw, value.lower(), IndicatorType.FILE_HASH, algorithm)


def _detect_ip(raw: str, value: str) -> DetectedIndicator | None:
    version = _ip_version(value)
    if version is None:
        return None
    return DetectedIndicator(raw, value, IndicatorType.IP, f"ipv{version}", osint_kind="ip")


def _detect_btc_address(raw: str, value: str) -> DetectedIndicator | None:
    if _BTC_BASE58_RE.match(value):
        return DetectedIndicator(raw, value, IndicatorType.BTC_ADDRESS, "base58")
    if _BTC_BECH32_RE.match(value):
        return DetectedIndicator(raw, value, IndicatorType.BTC_ADDRESS, "bech32")
    return None


def _ip_version(value: str) -> int | None:
    """Return 4 or 6 if *value* is a valid IP address (strict inet_pton), else ``None``."""
    for family, version in ((socket.AF_INET, 4), (socket.AF_INET6, 6)):
        try:
            socket.inet_pton(family, value)
        except OSError:
            continue
        return version
    return None


def _is_domain(value: str) -> bool:
    """True iff *value* is a dotted hostname with a valid, alphabetic final label."""
    candidate = value.rstrip(".")
    if len(candidate) > 253 or "." not in candidate:
        return False
    labels = candidate.split(".")
    if not all(_DNS_LABEL_RE.match(label) for label in labels):
        return False
    # The TLD (final label) must be alphabetic — rejects "10.0" and other non-hostnames.
    return labels[-1].isalpha() and len(labels[-1]) >= 2
