"""The canonical Entity model and value-normalization rules (CLAUDE.md §5)."""

from __future__ import annotations

import ipaddress
from collections.abc import Callable
from datetime import datetime
from enum import StrEnum
from typing import Any
from urllib.parse import urlsplit, urlunsplit

import idna
from Crypto.Hash import keccak
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from .common import fill_zone_provenance, require_utc, validate_confidence


class EntityType(StrEnum):
    """The canonical entity types. Exactly the set in CLAUDE.md §5 — no more, no
    fewer. New types require a shared-schema change, never a local addition."""

    IP = "IP"
    DOMAIN = "Domain"
    URL = "URL"
    FILE_HASH = "FileHash"
    WEB_RESOURCE = "WebResource"
    WALLET = "Wallet"
    TRANSACTION = "Transaction"
    EMAIL_ADDRESS = "EmailAddress"
    EMAIL_MESSAGE = "EmailMessage"
    PHONE_NUMBER = "PhoneNumber"
    ACCOUNT = "Account"
    IDENTITY = "Identity"
    ACCESS_KEY = "AccessKey"
    OAUTH_APP = "OAuthApp"
    SESSION_TOKEN = "SessionToken"
    CLOUD_RESOURCE = "CloudResource"
    DEVICE = "Device"
    PROCESS = "Process"
    MUTEX = "Mutex"
    REGISTRY_KEY = "RegistryKey"
    ALIAS = "Alias"
    ONION_ADDRESS = "OnionAddress"
    LEAKED_CREDENTIAL = "LeakedCredential"
    VICTIM_ORG = "VictimOrg"
    THREAT_ACTOR = "ThreatActor"
    CAMPAIGN = "Campaign"
    MITRE_TECHNIQUE = "MitreTechnique"
    MALWARE_FAMILY = "MalwareFamily"


_HEX_DIGITS = frozenset("0123456789abcdefABCDEF")


def _normalize_domain(value: str) -> str:
    """Lowercase, strip a trailing root dot, and IDN-encode each label to punycode.

    Non-ASCII labels are encoded with the ``idna`` package under IDNA2008/UTS-46
    (non-transitional), *not* the stdlib ``idna`` codec (IDNA2003). The two
    disagree on real domains — IDNA2003 maps ``ß`` to ``ss`` and ``münchen``
    differently — and because normalized domains are the join key in the
    correlation graph, a divergence here silently splits one identifier into two
    and drops a link between evidence. Assumes each non-ASCII label is a valid
    IDN label; an invalid label raises ``idna.IDNAError`` rather than being
    silently mangled.
    """
    trimmed = value.strip().rstrip(".")
    labels: list[str] = []
    for label in trimmed.split("."):
        if label.isascii():
            labels.append(label.lower())
        else:
            labels.append(idna.encode(label, uts46=True).decode("ascii"))
    return ".".join(labels)


def _normalize_ip(value: str) -> str:
    """Strip an IPv6 zone identifier and compress to canonical form.

    An input that is not a valid IP address is preserved (stripped) rather than
    rejected — value validity is a module concern, not a normalization concern.
    """
    candidate = value.strip().split("%", 1)[0]
    try:
        return str(ipaddress.ip_address(candidate))
    except ValueError:
        return value.strip()


def _to_eip55(hex_body: str) -> str:
    """Apply EIP-55 mixed-case checksum to a 40-char hex address body."""
    body = hex_body.lower()
    digest = keccak.new(digest_bits=256)
    digest.update(body.encode("ascii"))
    hashed = digest.hexdigest()
    out: list[str] = []
    for index, char in enumerate(body):
        if char.isdigit():
            out.append(char)
        else:
            out.append(char.upper() if int(hashed[index], 16) >= 8 else char.lower())
    return "0x" + "".join(out)


def _normalize_wallet(value: str) -> str:
    """EIP-55 checksum EVM addresses; preserve any other wallet verbatim.

    Non-EVM wallets (e.g. base58 Bitcoin addresses) are case-sensitive and must
    not be altered.
    """
    stripped = value.strip()
    if stripped[:2].lower() == "0x":
        body = stripped[2:]
        if len(body) == 40 and all(ch in _HEX_DIGITS for ch in body):
            return _to_eip55(body)
    return stripped


def _normalize_file_hash(value: str) -> str:
    """Lowercase hex."""
    return value.strip().lower()


def _normalize_email(value: str) -> str:
    """Lowercase the domain; preserve local-part case (RFC 5321 local-parts are
    case-sensitive)."""
    stripped = value.strip()
    local, separator, domain = stripped.rpartition("@")
    if not separator:
        return stripped
    return f"{local}@{_normalize_domain(domain)}"


# Scheme -> default port, dropped from a normalized URL so ``http://h`` and
# ``http://h:80`` are one join key.
_DEFAULT_PORTS: dict[str, int] = {
    "http": 80,
    "https": 443,
    "ftp": 21,
    "ws": 80,
    "wss": 443,
}


def _normalize_url(value: str) -> str:
    """Canonicalize a URL so it shares its host's join key with a bare host.

    Lowercases the scheme, canonicalizes the host with the *same* rules a
    :class:`EntityType.DOMAIN`/``IP`` uses (so ``http://Example.COM/a`` and the
    bare domain ``example.com`` correlate on host), drops the scheme's default
    port, and preserves userinfo, path, query, and fragment verbatim (they are
    case- and content-significant). An input without a parseable host is returned
    stripped rather than mangled — value validity is a module concern.
    """
    stripped = value.strip()
    parsed = urlsplit(stripped)
    hostname = parsed.hostname
    if not parsed.scheme or hostname is None:
        return stripped
    scheme = parsed.scheme.lower()
    try:
        ip_obj = ipaddress.ip_address(hostname)
    except ValueError:
        norm_host = _normalize_domain(hostname)
    else:
        norm_host = f"[{ip_obj}]" if ip_obj.version == 6 else str(ip_obj)
    userinfo = ""
    if parsed.username:
        userinfo = parsed.username
        if parsed.password is not None:
            userinfo += f":{parsed.password}"
        userinfo += "@"
    try:
        port = parsed.port
    except ValueError:
        port = None
    port_part = f":{port}" if port is not None and _DEFAULT_PORTS.get(scheme) != port else ""
    netloc = f"{userinfo}{norm_host}{port_part}"
    return urlunsplit((scheme, netloc, parsed.path, parsed.query, parsed.fragment))


def _normalize_phone(value: str) -> str:
    """Normalize to E.164 when a country is determinable; else digit-strip only.

    A leading ``+`` (or an international ``00`` prefix) means the country code is
    present, so the number can be rendered E.164 as ``+<digits>``. Otherwise the
    country is **not** determinable — the result is the digit-stripped local form
    (no ``+``), and a country code is never guessed. The presence or absence of the
    leading ``+`` in the normalized value is itself the record of whether E.164 was
    achievable; a module emitting a country-less number should also note the
    limitation on the entity (the normalizer only produces the canonical string).

    Idempotent: ``+<digits>`` re-normalizes to itself, and a digit-stripped local
    form re-normalizes to itself.
    """
    stripped = value.strip()
    if stripped.startswith("+"):
        digits = "".join(ch for ch in stripped[1:] if ch.isdigit())
        return f"+{digits}" if digits else stripped
    digits = "".join(ch for ch in stripped if ch.isdigit())
    # An international '00' prefix carries the country code; convert to '+'. Only a
    # local number is left as bare digits (country undetermined — never guessed).
    if stripped.startswith("00") and len(digits) > 2:
        return f"+{digits[2:]}"
    return digits or stripped


def _normalize_malware_family(value: str) -> str:
    """Lowercase canonical family name.

    Family *aliases* (e.g. ``Emotet`` vs ``Geodo``) are deliberately NOT resolved
    here — mapping one family name to another is a correlation-layer concern, not
    entity canonicalization. This only case-folds the given name.
    """
    return value.strip().lower()


def _normalize_web_resource(value: str) -> str:
    """Lowercase hex of the fetched content's SHA-256 — a WebResource's identity.

    A ``WebResource`` is one captured fetch of web content, and its identity is the
    *content* hash: the same bytes captured from two URLs correlate to one node,
    and the same URL serving different bytes yields different nodes. ``value`` is
    therefore the content SHA-256 (the source URL and fetch time are provenance
    *attributes*, not identity). Lowercased like a file hash, but a distinct entity
    type — so an OSINT web capture never collides with a malware ``FileHash``.
    """
    return value.strip().lower()


_NORMALIZERS: dict[EntityType, Callable[[str], str]] = {
    EntityType.DOMAIN: _normalize_domain,
    EntityType.IP: _normalize_ip,
    EntityType.URL: _normalize_url,
    EntityType.WALLET: _normalize_wallet,
    EntityType.FILE_HASH: _normalize_file_hash,
    EntityType.WEB_RESOURCE: _normalize_web_resource,
    EntityType.EMAIL_ADDRESS: _normalize_email,
    EntityType.PHONE_NUMBER: _normalize_phone,
    EntityType.MALWARE_FAMILY: _normalize_malware_family,
}


def normalize_value(entity_type: EntityType, value: str) -> str:
    """Canonicalize *value* for *entity_type*.

    Guaranteed idempotent: ``normalize_value(t, normalize_value(t, x))`` equals
    ``normalize_value(t, x)`` for every entity type. Types without a specific
    rule are stripped of surrounding whitespace only.
    """
    normalizer = _NORMALIZERS.get(entity_type)
    return normalizer(value) if normalizer is not None else value.strip()


class Entity(BaseModel):
    """A normalized observation of a real-world identifier.

    Frozen and immutable. ``normalized_value`` is always recomputed from
    ``value`` and ``entity_type`` at construction — a caller-supplied
    ``normalized_value`` is ignored to guarantee integrity.
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    entity_type: EntityType
    value: str = Field(min_length=1)
    normalized_value: str = Field(min_length=1)
    first_seen: datetime
    first_seen_original_tz: str = Field(min_length=1)
    last_seen: datetime
    last_seen_original_tz: str = Field(min_length=1)
    confidence: float | None = None
    source_module: str = Field(min_length=1)
    attributes: dict[str, Any] = Field(default_factory=dict)

    @model_validator(mode="before")
    @classmethod
    def _record_original_timezones(cls, data: Any) -> Any:  # noqa: ANN401 (pydantic before-validator input is arbitrary)
        """Capture each timestamp's original zone before UTC conversion (R8)."""
        if not isinstance(data, dict):
            return data
        return fill_zone_provenance(
            data,
            {
                "first_seen": "first_seen_original_tz",
                "last_seen": "last_seen_original_tz",
            },
        )

    @model_validator(mode="before")
    @classmethod
    def _fill_normalized_value(cls, data: Any) -> Any:  # noqa: ANN401 (pydantic before-validator input is arbitrary)
        if not isinstance(data, dict):
            return data
        raw_value = data.get("value")
        raw_type = data.get("entity_type")
        if not isinstance(raw_value, str):
            return data
        if isinstance(raw_type, EntityType):
            entity_type = raw_type
        elif isinstance(raw_type, str):
            try:
                entity_type = EntityType(raw_type)
            except ValueError:
                return data  # let field validation report the invalid entity_type
        else:
            return data
        return {**data, "normalized_value": normalize_value(entity_type, raw_value)}

    @field_validator("first_seen", "last_seen", mode="after")
    @classmethod
    def _timestamps_must_be_utc(cls, value: datetime) -> datetime:
        return require_utc(value)

    @field_validator("confidence")
    @classmethod
    def _confidence_in_range(cls, value: float | None) -> float | None:
        return validate_confidence(value)
