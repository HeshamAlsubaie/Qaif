"""Exclusion rules: which indicators are filtered, and *why* (recorded, never silent).

Two categories are excluded from entity output but recorded in the exclusion
artifact (requirement 3):

* non-globally-routable IPs — RFC1918 private, loopback, link-local, CGNAT,
  documentation ranges, multicast, and otherwise reserved; and
* domains on a configurable benign allowlist (and their subdomains).

Each returns a human-readable *rule label* so the artifact can state exactly what
decided to hide the value. Silent filtering is unacceptable in forensics.
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass

# Specific ranges are matched explicitly and BEFORE the generic is_private check:
# in Python 3.12 is_private is True for 0.0.0.0/8 and 240.0.0.0/4 too, so relying
# on it first would mislabel unspecified/reserved addresses as "private".
_RFC1918 = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
)
_CGNAT_V4 = ipaddress.ip_network("100.64.0.0/10")  # RFC6598
_DOC_NETS = (
    ipaddress.ip_network("192.0.2.0/24"),  # RFC5737 TEST-NET-1
    ipaddress.ip_network("198.51.100.0/24"),  # RFC5737 TEST-NET-2
    ipaddress.ip_network("203.0.113.0/24"),  # RFC5737 TEST-NET-3
    ipaddress.ip_network("2001:db8::/32"),  # RFC3849 documentation
)


@dataclass(frozen=True)
class ExclusionRecord:
    """One excluded indicator, with the rule that excluded it and where it was."""

    value: str
    entity_type: str
    rule: str
    raw_match: str
    byte_offset: int
    byte_length: int
    line_number: int


def classify_reserved_ip(value: str) -> str | None:
    """Return the exclusion rule label if *value* is a non-global IP, else None.

    A globally-routable address returns None (it is kept). Anything else is
    classified into the most specific readable rule. Assumes *value* is already a
    valid IP string (the caller validated it); a non-IP returns None.
    """
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return None
    if ip.is_loopback:
        return "loopback"
    if ip.is_link_local:
        return "link-local"
    if ip.version == 4 and ip in _CGNAT_V4:
        return "CGNAT (RFC6598)"
    if any(ip in net for net in _DOC_NETS):
        return "documentation range (RFC5737/RFC3849)"
    if ip.is_multicast:
        return "multicast"
    if ip.is_unspecified:
        return "unspecified"
    if any(ip in net for net in _RFC1918):
        return "RFC1918 private"
    # is_reserved before is_private: in 3.12 a reserved v4 block (e.g. 240/4) is
    # also is_private, and "reserved" is the more precise label.
    if ip.is_reserved:
        return "reserved"
    if ip.is_private:  # v6 unique-local (fc00::/7)
        return "private/unique-local"
    if not ip.is_global:
        return "non-global/reserved"
    return None


def match_allowlisted_domain(normalized_domain: str, allowlist: frozenset[str]) -> str | None:
    """Return the matched allowlist entry if *normalized_domain* is benign, else None.

    Matches an exact allowlisted domain or any subdomain of one (``a.example.com``
    matches an allowlisted ``example.com``). Inputs are already normalized by the
    contract normalizer, so this is a plain string comparison.
    """
    if not allowlist:
        return None
    for entry in allowlist:
        if normalized_domain == entry or normalized_domain.endswith("." + entry):
            return entry
    return None
