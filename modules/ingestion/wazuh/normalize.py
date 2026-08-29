"""Normalize a raw Wazuh alert into a QAIF-shaped alert dict the UI can render.

An alert is a SIGNAL that launches investigation — NOT evidence and NOT custody. Normalization only
reshapes what Wazuh reported into a stable dict; it seals nothing. Two things matter:

* **R8 timestamps.** ``normalized_utc`` is the alert's ``@timestamp`` normalized to UTC with a
  trailing ``Z``; ``original_timestamp`` is the alert's ``timestamp`` field with its ORIGINAL offset
  (e.g. ``-07:00``) preserved. Both are kept — normalize to UTC, retain the original zone.
* **Extracted indicators.** ``detect.py`` is run over the alert text (``full_log`` + data fields) to
  pull any IPs / hashes / domains / URLs, so the UI's "research this alert" can hand them to the
  search engine. Returned as a ``{value, type}`` list — possibly empty, never fabricated.
"""

from __future__ import annotations

import json
import re
from typing import Any

from modules.lookup.detect import detect

# Candidate-substring regexes, tried in order. Each match is then CONFIRMED (and normalized) by
# detect.py, so the type verdict is detect's, not these coarse shapes. URLs before hashes before
# IPv4 before domains; detect rejects non-indicators (e.g. a dotted word with a numeric TLD label).
_URL_RE = re.compile(r"(?:https?|ftps?)://[^\s\"'<>()\[\]{}]+", re.IGNORECASE)
_HASH_RE = re.compile(r"\b[0-9a-fA-F]{64}\b|\b[0-9a-fA-F]{40}\b|\b[0-9a-fA-F]{32}\b")
_IPV4_RE = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b")
_DOMAIN_RE = re.compile(r"\b(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,}\b")
_CANDIDATE_RES = (_URL_RE, _HASH_RE, _IPV4_RE, _DOMAIN_RE)


def normalize_alert(hit: dict[str, Any]) -> dict[str, Any]:
    """Map one raw OpenSearch hit (``{_id, _index, _source}``) to a normalized alert dict.

    Defensive by construction: missing/oddly-shaped fields degrade to empty values rather than
    raising, so a single malformed alert never crashes the feed (a read source degrades, R).
    """
    source = hit.get("_source")
    source = source if isinstance(source, dict) else {}
    rule = source.get("rule")
    rule = rule if isinstance(rule, dict) else {}
    agent = source.get("agent")
    agent = agent if isinstance(agent, dict) else {}

    at_timestamp = source.get("@timestamp")
    original = source.get("timestamp")
    full_log = source.get("full_log") or source.get("message") or ""
    raw_groups = rule.get("groups")
    groups = [str(g) for g in raw_groups] if isinstance(raw_groups, list) else []
    index = hit.get("_index")

    return {
        "id": str(hit.get("_id", "")),
        "index": index if isinstance(index, str) else None,
        "rule": {
            "id": str(rule.get("id", "")),
            "level": _as_int(rule.get("level")),
            "description": str(rule.get("description", "")),
            "groups": groups,
        },
        "agent": {"id": str(agent.get("id", "")), "name": str(agent.get("name", ""))},
        "full_log": str(full_log),
        "normalized_utc": _to_utc_z(at_timestamp),
        # The ORIGINAL offset is preserved verbatim (R8 provenance); fall back to @timestamp only if
        # the alert carried no separate original-zone timestamp.
        "original_timestamp": original
        if isinstance(original, str)
        else (at_timestamp if isinstance(at_timestamp, str) else None),
        "extracted_indicators": extract_indicators(_alert_text(source)),
    }


def extract_indicators(text: str) -> list[dict[str, str]]:
    """Pull recognized indicators (IP/hash/domain/URL) out of *text*, deduped, in first-seen order.

    Each candidate substring is confirmed by :func:`detect`, which normalizes it and rejects
    non-indicators — so the type is detect's verdict, never a coarse-regex guess. Returns
    ``[{"value", "type"}, ...]``; an empty list when nothing recognizable is present.
    """
    seen: set[tuple[str, str]] = set()
    indicators: list[dict[str, str]] = []
    for regex in _CANDIDATE_RES:
        for match in regex.findall(text):
            detected = detect(match)
            if not detected.recognized:
                continue
            key = (detected.value, detected.type.value)
            if key in seen:
                continue
            seen.add(key)
            indicators.append({"value": detected.value, "type": detected.type.value})
    return indicators


def _alert_text(source: dict[str, Any]) -> str:
    """The searchable text of an alert: its ``full_log`` plus any structured ``data`` fields."""
    parts: list[str] = []
    full_log = source.get("full_log") or source.get("message")
    if isinstance(full_log, str):
        parts.append(full_log)
    data = source.get("data")
    if data is not None:
        # Stringify the whole data object so nested fields (srcip, dstip, url, …) are scanned too.
        parts.append(json.dumps(data, default=str))
    return "\n".join(parts)


def _to_utc_z(value: object) -> str | None:
    """Normalize an ``@timestamp`` string to UTC with a trailing ``Z`` (R8). ``None`` if absent.

    Wazuh's ``@timestamp`` is already UTC; this only guarantees the canonical ``Z`` suffix — a
    ``+00:00`` offset becomes ``Z``, and a bare (zoneless) value is stamped ``Z`` (UTC-assumed).
    """
    if not isinstance(value, str) or not value.strip():
        return None
    text = value.strip()
    if text.endswith("Z"):
        return text
    if text.endswith("+00:00"):
        return f"{text[:-6]}Z"
    # A value carrying a non-UTC offset is unexpected for @timestamp; keep it verbatim rather than
    # silently shifting it (the original-offset field is `original_timestamp`).
    if _has_offset(text):
        return text
    return f"{text}Z"


def _has_offset(text: str) -> bool:
    """True if *text* already carries a timezone offset (``Z`` or ``±HH:MM`` after the time)."""
    return text.endswith("Z") or bool(re.search(r"[+-]\d{2}:\d{2}$", text))


def _as_int(value: object) -> int | None:
    """Coerce a rule level to ``int`` (Wazuh sends it as a string or number), else ``None``."""
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, str) and value.strip().lstrip("-").isdigit():
        return int(value.strip())
    return None
