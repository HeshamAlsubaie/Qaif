"""Extract IOC candidates from text, with defang-aware detection and masking.

The pipeline runs the most *containing* patterns first (URLs, then emails), and
masks the spans they consume so a lower-precedence pattern cannot re-extract a
piece of them — this is what stops the domain inside an email, or the
``email=...`` inside a URL query, from becoming a second entity.

A URL is a deliberate exception: its span is masked *except its host*, so the
host is still picked up by the domain/IP pass and emitted as its own entity (with
its own offset) — a URL and a bare host then correlate on that host, while the
URL's path/query stays masked.

Detection casts a defang-tolerant net; correctness is confirmed here by real
parsers (``ipaddress`` for IPs) and length classification (hashes). Nothing is
normalized here — that is the contract's job; the caller builds Entities, which
recompute ``normalized_value`` from ``value``.
"""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from core.contracts import EntityType

from . import patterns
from .defang import refang

# A sink the extractors push accepted candidates into.
_Add = Callable[["Candidate"], None]

# Trailing characters trimmed from a URL match — sentence punctuation and closing
# brackets/quotes that regularly follow a URL but are not part of it.
_URL_TRAILING = ".,;:!?)]}>\"'`"

# hash hex length -> algorithm label.
_HASH_ALGOS = {32: "md5", 40: "sha1", 64: "sha256"}


@dataclass(frozen=True)
class Candidate:
    """One detected indicator, before Entity construction.

    ``value`` is the refanged (live) form; ``raw_match`` is the literal source
    substring at ``[start, end)`` (character offsets), which may be defanged.
    ``defanged`` records whether refanging changed anything.
    """

    entity_type: EntityType
    value: str
    raw_match: str
    start: int
    end: int
    defanged: bool
    attributes: dict[str, Any] = field(default_factory=dict)


class _Mask:
    """Tracks which character positions have been consumed by an extractor."""

    def __init__(self, length: int) -> None:
        self._taken = bytearray(length)

    def is_free(self, start: int, end: int) -> bool:
        return not any(self._taken[start:end])

    def take(self, start: int, end: int) -> None:
        for i in range(start, end):
            self._taken[i] = 1


def _valid_ip(value: str, version: int) -> str | None:
    """Return the canonical IP string if *value* parses at *version*, else None."""
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return None
    return str(ip) if ip.version == version else None


def extract_candidates(text: str) -> list[Candidate]:
    """Return all IOC candidates in *text*, ordered by source position.

    Runs the extractors in precedence order over a shared mask so no character is
    claimed twice (URL hosts excepted, by design). Every candidate carries the
    character offsets of its literal source substring.
    """
    mask = _Mask(len(text))
    out: list[Candidate] = []

    def add(cand: Candidate) -> None:
        out.append(cand)

    _extract_urls(text, mask, add)
    _extract_emails(text, mask, add)
    _extract_hashes(text, mask, add)
    _extract_simple(text, mask, add, patterns.RE_EVM, EntityType.WALLET, {"wallet_type": "evm"})
    _extract_simple(text, mask, add, patterns.RE_BTC, EntityType.WALLET, {"wallet_type": "bitcoin"})
    _extract_ipv6(text, mask, add)
    _extract_ipv4(text, mask, add)
    _extract_simple(text, mask, add, patterns.RE_REGISTRY, EntityType.REGISTRY_KEY, {})
    _extract_simple(text, mask, add, patterns.RE_MUTEX, EntityType.MUTEX, {})
    _extract_domains(text, mask, add)

    out.sort(key=lambda c: (c.start, c.end))
    return out


def _candidate(entity_type: EntityType, raw: str, start: int, end: int, **attrs: str) -> Candidate:
    live = refang(raw)
    return Candidate(
        entity_type=entity_type,
        value=live,
        raw_match=raw,
        start=start,
        end=end,
        defanged=live != raw,
        attributes=dict(attrs),
    )


def _extract_urls(text: str, mask: _Mask, add: _Add) -> None:
    for m in patterns.RE_URL.finditer(text):
        start, end = m.span()
        if not mask.is_free(start, end):
            continue
        raw = m.group()
        trimmed = raw.rstrip(_URL_TRAILING)
        end = start + len(trimmed)
        add(_candidate(EntityType.URL, trimmed, start, end))
        # Mask everything except the host, so the host is emitted separately with
        # its own offset by the domain/IP pass.
        host_start, host_end = m.span("host")
        mask.take(start, host_start)
        mask.take(host_end, end)


def _extract_emails(text: str, mask: _Mask, add: _Add) -> None:
    for m in patterns.RE_EMAIL.finditer(text):
        start, end = m.span()
        if not mask.is_free(start, end):
            continue
        add(_candidate(EntityType.EMAIL_ADDRESS, m.group(), start, end))
        mask.take(start, end)


def _extract_hashes(text: str, mask: _Mask, add: _Add) -> None:
    for m in patterns.RE_HASH.finditer(text):
        start, end = m.span()
        if not mask.is_free(start, end):
            continue
        raw = m.group()
        add(_candidate(EntityType.FILE_HASH, raw, start, end, hash_type=_HASH_ALGOS[len(raw)]))
        mask.take(start, end)


def _extract_simple(
    text: str,
    mask: _Mask,
    add: _Add,
    regex: re.Pattern[str],
    entity_type: EntityType,
    attrs: dict[str, Any],
) -> None:
    for m in regex.finditer(text):
        start, end = m.span()
        if not mask.is_free(start, end):
            continue
        add(_candidate(entity_type, m.group(), start, end, **attrs))
        mask.take(start, end)


def _extract_ipv6(text: str, mask: _Mask, add: _Add) -> None:
    for m in patterns.RE_IPV6.finditer(text):
        start, end = m.span()
        if not mask.is_free(start, end):
            continue
        canonical = _valid_ip(refang(m.group()), version=6)
        if canonical is None:
            continue
        add(_candidate(EntityType.IP, m.group(), start, end))
        mask.take(start, end)


def _extract_ipv4(text: str, mask: _Mask, add: _Add) -> None:
    for m in patterns.RE_IPV4.finditer(text):
        start, end = m.span()
        if not mask.is_free(start, end):
            continue
        # "version 10.0.0.1" / "v4.2.1.8" are dotted versions, not addresses.
        if patterns.RE_VERSION_PREFIX.search(text[max(0, start - 16) : start]):
            continue
        if _valid_ip(refang(m.group()), version=4) is None:
            continue
        add(_candidate(EntityType.IP, m.group(), start, end))
        mask.take(start, end)


def _extract_domains(text: str, mask: _Mask, add: _Add) -> None:
    for m in patterns.RE_DOMAIN.finditer(text):
        start, end = m.span()
        if not mask.is_free(start, end):
            continue
        raw = m.group()
        tld = refang(raw).rsplit(".", 1)[-1].lower()
        if tld in patterns.FILE_EXTENSIONS or tld == "onion":
            # A filename (report.pdf) or an onion address (out of this module's
            # scope) — not a DNS domain. Skipped, not masked.
            continue
        add(_candidate(EntityType.DOMAIN, raw, start, end))
        mask.take(start, end)
