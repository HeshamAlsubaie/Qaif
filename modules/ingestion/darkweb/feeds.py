"""Parse aggregated leak-feed records into leak-claim METADATA — never content.

The feed (ransomware.live-style) republishes a threat group's own leak-site post.
This parser reads only the *metadata* of each claim — group, victim org,
disclosure date, a claimed-data description string, and the source feed URL — plus
optional onion addresses, wallets, and a leaked-credential COUNT when the feed
reports them. It never fetches, follows, or stores the leaked content itself: a
screenshot/data URL in a record is ignored, not retrieved (Constraint 2).

Field names are this build's reading of the ransomware.live v2 schema and are
UNVERIFIED against the live API (see docs/ENVIRONMENT.md §14); records are read
defensively, so a shape mismatch yields fewer claims rather than a crash.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any


@dataclass(frozen=True)
class LeakClaim:
    """Metadata of one leak-site claim. No leaked content — by construction."""

    group: str
    victim: str
    disclosed: datetime | None
    description: str
    source_url: str
    onion_addresses: tuple[str, ...]
    wallets: tuple[str, ...]
    credential_count: int | None


def _parse_date(value: object) -> datetime | None:
    if not isinstance(value, str) or not value.strip():
        return None
    try:
        parsed = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=UTC)
    return parsed.astimezone(UTC)


def _str_list(value: object) -> tuple[str, ...]:
    if isinstance(value, list):
        return tuple(item for item in value if isinstance(item, str) and item)
    return ()


def _records(payload: Any) -> list[dict[str, Any]]:  # noqa: ANN401 (feed payload is arbitrary JSON)
    if isinstance(payload, list):
        candidates = payload
    elif isinstance(payload, dict):
        candidates = payload.get("data") or payload.get("victims") or []
    else:
        candidates = []
    return [record for record in candidates if isinstance(record, dict)]


def parse_recent_victims(payload: Any, source_url: str) -> list[LeakClaim]:  # noqa: ANN401
    """Map a recent-victims feed payload to :class:`LeakClaim` metadata records.

    A record missing a group or victim is skipped (it carries no indicator). The
    ``credential_count`` is a COUNT only — never any credential content.
    """
    claims: list[LeakClaim] = []
    for record in _records(payload):
        group = str(record.get("group_name") or record.get("group") or "").strip()
        victim = str(record.get("victim") or record.get("post_title") or "").strip()
        if not group or not victim:
            continue
        raw_count = record.get("credentials_count") or record.get("infostealer_count")
        credential_count = (
            int(raw_count)
            if isinstance(raw_count, int | float) and not isinstance(raw_count, bool)
            else None
        )
        claims.append(
            LeakClaim(
                group=group,
                victim=victim,
                disclosed=_parse_date(
                    record.get("discovered") or record.get("published") or record.get("date")
                ),
                description=str(record.get("description") or ""),
                source_url=source_url,
                onion_addresses=_str_list(record.get("onions") or record.get("locations")),
                wallets=_str_list(record.get("wallets") or record.get("crypto")),
                credential_count=credential_count,
            )
        )
    return claims
