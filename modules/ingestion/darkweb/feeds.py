"""Parse the data.ransomware.live static mirror into leak-claim METADATA.

The mirror republishes a threat group's own leak-site post as structured JSON.
This parser reads only the *metadata* of each victim record — group handle, victim
title, the two disclosure timestamps, country, sector, and source links — plus the
onion mirrors listed in a group record. It never fetches, follows, or stores the
leaked content itself.

**R9 — the ``description`` field is opaque claim text, never mined.** It carries
the attacker's verbatim claim and frequently itemizes the victim PII the group
says it stole (passports, driver's licences, financials, credit cards). The parser
copies it as a single string and *nothing else*: it never runs a regex over it,
never extracts an email/card/ID, and never turns any of it into an entity. The
connector records THAT A CLAIM WAS MADE; it does not parse the claim. The
``extrainfos`` block is likewise reduced to **integer counts only** — every
string/list/nested value is dropped, so no compromised record can reach an entity,
the database, or storage.

Field names follow the **live, verified** mirror schema (``group_name``,
``post_title``, ``discovered``, ``published``, ``country``, ``activity``,
``post_url``, ``website``, ``extrainfos`` for victims; ``name``,
``locations[].fqdn`` for groups) — confirmed against a live response on
2026-08-26, NOT from the published REST docs, which named different fields (see
docs/ENVIRONMENT.md §14). Every record is read defensively: a shape mismatch
yields fewer claims, never a crash and never mislabelled content.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any


@dataclass(frozen=True)
class LeakClaim:
    """Metadata of one leak-site claim. No leaked content — by construction.

    ``discovered`` (when the aggregator first observed the post) and ``published``
    (the attacker's own claimed publish date) are two DISTINCT events, each kept as
    a timezone-aware datetime so the caller can UTC-normalize it and record its
    original zone separately (R8).

    ``description`` is the attacker's opaque claim text — it is stored verbatim and
    is NEVER parsed for PII (R9). ``extra_counts`` is a tuple of ``(label, count)``
    pairs taken *only* from integer-valued keys of ``extrainfos``; it never holds a
    compromised record.
    """

    group: str
    victim: str
    discovered: datetime | None
    published: datetime | None
    description: str
    country: str | None
    activity: str | None
    post_url: str | None
    website: str | None
    extra_counts: tuple[tuple[str, int], ...]
    source_url: str


@dataclass(frozen=True)
class GroupProfile:
    """Metadata of one tracked ransomware group: handle + passive infra.

    ``onions`` are the ``locations[].fqdn`` strings the mirror already published —
    passive infrastructure. We only read the string; Tor is never contacted.
    """

    name: str
    onions: tuple[str, ...]
    raas: bool | None
    victim_count: int | None
    date: str | None
    description: str


def _parse_date(value: object) -> datetime | None:
    """Parse an ISO-8601 string to an aware datetime, preserving its offset (R8).

    The original offset is deliberately NOT collapsed to UTC here — the caller
    records it via :func:`core.contracts.common.zone_provenance` before converting,
    so the provenance of a non-UTC timestamp survives. A naive value is assumed UTC.
    """
    if not isinstance(value, str) or not value.strip():
        return None
    try:
        parsed = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=UTC)
    return parsed


def _opt_str(value: object) -> str | None:
    """Return a non-empty stripped string, or ``None`` (treats ``""`` as absent)."""
    if isinstance(value, str) and value.strip():
        return value.strip()
    return None


def _counts_only(value: object) -> tuple[tuple[str, int], ...]:
    """Extract ONLY integer counts from a metadata block (R9).

    Every non-integer value — strings, lists, nested dicts, i.e. anything that
    could be a compromised record — is dropped. Booleans (an ``int`` subclass) are
    excluded so a flag is never counted. The result carries counts, never content.
    """
    if not isinstance(value, dict):
        return ()
    counts: list[tuple[str, int]] = []
    for key, raw in value.items():
        if isinstance(raw, bool):
            continue
        if isinstance(raw, int):
            counts.append((str(key), raw))
        elif isinstance(raw, float) and raw.is_integer():
            counts.append((str(key), int(raw)))
        # strings / lists / dicts (potential compromised records) are ignored.
    return tuple(counts)


def _records(payload: Any) -> list[dict[str, Any]]:  # noqa: ANN401 (feed payload is arbitrary JSON)
    """Coerce a mirror payload to a list of dict records, defensively.

    The static dumps are bare JSON arrays; a ``{"data"|"victims": [...]}`` wrapper
    is tolerated in case a future dump nests its rows.
    """
    if isinstance(payload, list):
        candidates = payload
    elif isinstance(payload, dict):
        candidates = payload.get("data") or payload.get("victims") or []
    else:
        candidates = []
    return [record for record in candidates if isinstance(record, dict)]


def parse_victims(payload: Any, source_url: str) -> list[LeakClaim]:  # noqa: ANN401
    """Map a ``victims.json`` payload to leak-claim metadata.

    A record missing a group handle or victim title is skipped (it carries no
    indicator). ``description`` is copied verbatim and never parsed (R9);
    ``extrainfos`` is reduced to integer counts only.
    """
    claims: list[LeakClaim] = []
    for record in _records(payload):
        group = str(record.get("group_name") or "").strip()
        victim = str(record.get("post_title") or "").strip()
        if not group or not victim:
            continue
        claims.append(
            LeakClaim(
                group=group,
                victim=victim,
                discovered=_parse_date(record.get("discovered")),
                published=_parse_date(record.get("published")),
                # R9: opaque claim text — stored as-is, NEVER scanned for PII.
                description=str(record.get("description") or ""),
                country=_opt_str(record.get("country")),
                activity=_opt_str(record.get("activity")),
                post_url=_opt_str(record.get("post_url")),
                website=_opt_str(record.get("website")),
                extra_counts=_counts_only(record.get("extrainfos")),
                source_url=source_url,
            )
        )
    return claims


def _onions_from_locations(value: object) -> tuple[str, ...]:
    """Take onion addresses from a ``locations`` list of ``{"fqdn": ...}`` dicts.

    Any ``fqdn`` (or bare string) containing ``.onion`` is recorded, de-duplicated
    in order. The address string is all that is read — Tor is never contacted.
    """
    if not isinstance(value, list):
        return ()
    onions: list[str] = []
    for location in value:
        if isinstance(location, str) and ".onion" in location:
            onions.append(location.strip())
        elif isinstance(location, dict):
            fqdn = location.get("fqdn")
            if isinstance(fqdn, str) and ".onion" in fqdn:
                onions.append(fqdn.strip())
    return tuple(dict.fromkeys(onions))


def parse_groups(payload: Any) -> list[GroupProfile]:  # noqa: ANN401 (feed payload is arbitrary JSON)
    """Map a ``groups.json`` payload to group profiles (handle + onion mirrors)."""
    profiles: list[GroupProfile] = []
    seen: set[str] = set()
    for record in _records(payload):
        name = str(record.get("name") or "").strip()
        if not name or name in seen:
            continue
        seen.add(name)
        type_block = record.get("type")
        raas = type_block.get("raas") if isinstance(type_block, dict) else None
        victim_count = record.get("_victim_count")
        profiles.append(
            GroupProfile(
                name=name,
                onions=_onions_from_locations(record.get("locations")),
                raas=raas if isinstance(raas, bool) else None,
                victim_count=victim_count if isinstance(victim_count, int) else None,
                date=_opt_str(record.get("date")),
                description=str(record.get("description") or ""),
            )
        )
    return profiles


def onions_for_group(payload: Any, group: str) -> tuple[str, ...]:  # noqa: ANN401
    """Return the onion mirrors of *group* from a ``groups.json`` payload (or ())."""
    target = group.strip().lower()
    for profile in parse_groups(payload):
        if profile.name.lower() == target:
            return profile.onions
    return ()
