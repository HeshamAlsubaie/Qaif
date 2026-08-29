"""Normalize a raw Wazuh alert into a QAIF-shaped alert dict the UI can render.

An alert is a SIGNAL that launches investigation — NOT evidence and NOT custody. Normalization only
reshapes what Wazuh reported into a stable dict; it seals nothing. Two things matter:

* **R8 timestamps.** ``normalized_utc`` is the alert's ``@timestamp`` normalized to UTC with a
  trailing ``Z``; ``original_timestamp`` is the alert's ``timestamp`` field with its ORIGINAL offset
  (e.g. ``-07:00``) preserved. Both are kept — normalize to UTC, retain the original zone.
* **Extracted indicators.** Genuine indicators are pulled from BOTH the structured Sysmon/Windows
  data (``data.win.eventdata`` — file hashes, the agent IP, target-file/image paths) AND a scan of
  the free text (``full_log`` + remaining data fields) via ``detect.py``. Returned as a
  ``{value, type}`` list — possibly empty, NEVER fabricated: only what is actually present is
  emitted. An EID-11 with no hash field yields no hash; an EID-1 yields its real SHA-256/MD5.
"""

from __future__ import annotations

import ipaddress
import json
import re
from typing import Any

from modules.lookup.detect import IndicatorType, detect

# Candidate-substring regexes, tried in order. Each match is then CONFIRMED (and normalized) by
# detect.py, so the type verdict is detect's, not these coarse shapes. URLs before hashes before
# IPv4 before domains; detect rejects non-indicators (e.g. a dotted word with a numeric TLD label).
_URL_RE = re.compile(r"(?:https?|ftps?)://[^\s\"'<>()\[\]{}]+", re.IGNORECASE)
_HASH_RE = re.compile(r"\b[0-9a-fA-F]{64}\b|\b[0-9a-fA-F]{40}\b|\b[0-9a-fA-F]{32}\b")
_IPV4_RE = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b")
_DOMAIN_RE = re.compile(r"\b(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,}\b")
_CANDIDATE_RES = (_URL_RE, _HASH_RE, _IPV4_RE, _DOMAIN_RE)

# A non-network indicator type for forensic file artifacts (target files, process images). These are
# local PATHS, not domains/URLs — surfaced so the UI can show them, but NEVER forced through the
# domain detector (that is the "alerts.log became a domain" bug). Not a routable lookup type.
_FILE_PATH_TYPE = "file_path"

# The Sysmon ``hashes`` algorithms we surface as genuine FILE hashes the lookup sources accept.
# IMPHASH is deliberately excluded: it is an import-hash of a PE's import table, not a file digest,
# so it would only manufacture misleading "not found" results at VirusTotal/MalwareBazaar.
_FILE_HASH_ALGOS = frozenset({"MD5", "SHA1", "SHA256"})

# Known FILE EXTENSIONS that a dotted token can end in — used to reject filename tokens the domain
# regex would otherwise mislabel as domains (``net.exe``, ``eventstore.db``, ``alerts.log`` …). Only
# purely-alphabetic extensions matter here (detect already rejects a numeric final label like
# ``.ps1``). Deliberately excludes real TLDs (``com``/``net``/``org``/``io`` …) so a genuine domain
# such as ``www.virustotal.com`` is still extracted — we suppress filenames, not real hosts.
_FILE_EXTENSIONS = frozenset(
    {
        "exe",
        "dll",
        "sys",
        "db",
        "wer",
        "log",
        "conf",
        "cfg",
        "txt",
        "xml",
        "csv",
        "json",
        "yaml",
        "yml",
        "new",
        "tmp",
        "bak",
        "old",
        "dat",
        "ini",
        "lnk",
        "msi",
        "scr",
        "bat",
        "cmd",
        "vbs",
        "psm1",
        "service",
        "lock",
        "pid",
        "sock",
        "dmp",
        "etl",
        "evtx",
        "cab",
        "inf",
        "mui",
        "mof",
        "reg",
        "pdb",
        "cache",
        "tlog",
        "manifest",
        "bin",
        "obj",
        "lib",
    }
)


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

    # MITRE ATT&CK and the agent's IP are FORENSIC CONTEXT carried verbatim from the raw alert — added
    # only when actually present, so an alert without them keeps the minimal shape (no empty rows, no
    # fabricated mapping). The agent IP is ALSO extracted as an `ip` indicator (a searchable pivot);
    # here it is the agent's identity field for the detail view.
    rule_out: dict[str, Any] = {
        "id": str(rule.get("id", "")),
        "level": _as_int(rule.get("level")),
        "description": str(rule.get("description", "")),
        "groups": groups,
    }
    mitre = _mitre(rule)
    if mitre is not None:
        rule_out["mitre"] = mitre

    agent_out: dict[str, Any] = {"id": str(agent.get("id", "")), "name": str(agent.get("name", ""))}
    agent_ip = agent.get("ip")
    if isinstance(agent_ip, str) and agent_ip.strip():
        agent_out["ip"] = agent_ip.strip()

    return {
        "id": str(hit.get("_id", "")),
        "index": index if isinstance(index, str) else None,
        "rule": rule_out,
        "agent": agent_out,
        "full_log": str(full_log),
        "normalized_utc": _to_utc_z(at_timestamp),
        # The ORIGINAL offset is preserved verbatim (R8 provenance); fall back to @timestamp only if
        # the alert carried no separate original-zone timestamp.
        "original_timestamp": original
        if isinstance(original, str)
        else (at_timestamp if isinstance(at_timestamp, str) else None),
        "extracted_indicators": _extract_all_indicators(source),
    }


def _extract_all_indicators(source: dict[str, Any]) -> list[dict[str, str]]:
    """All genuine indicators for an alert: STRUCTURED (Sysmon data) first, then a free-text scan.

    Structured extraction reads the real forensic fields — ``data.win.eventdata.hashes`` (SHA-256 /
    MD5, IMPHASH skipped), ``agent.ip``, and the target-file / image PATHS — none of which a naive
    text scan handles correctly. The text scan then covers the remaining free text (``full_log`` and
    other data fields). Results are merged and deduped by ``(value, type)``, structured wins the
    ordering. Nothing is invented: absent fields contribute nothing.
    """
    seen: set[tuple[str, str]] = set()
    indicators: list[dict[str, str]] = []

    def add(value: str, type_: str) -> None:
        key = (value, type_)
        if key in seen:
            return
        seen.add(key)
        indicators.append({"value": value, "type": type_})

    # Pre-suppress the NON-file hashes (IMPHASH): its 32-hex value also sits in the Sysmon full_log,
    # where the free-text scan would otherwise grab it as a bogus MD5. Seed `seen` so it is skipped.
    for value in _excluded_hash_values(source):
        seen.add((value, IndicatorType.FILE_HASH.value))

    for value, type_ in _structured_indicators(source):
        add(value, type_)
    for item in extract_indicators(_alert_text(source)):
        add(item["value"], item["type"])
    return indicators


def _excluded_hash_values(source: dict[str, Any]) -> set[str]:
    """Normalized values of the Sysmon hash pairs we DON'T surface (IMPHASH / unknown algos).

    These are collected so the free-text scan can skip them — the ``full_log`` embeds the whole
    ``Hashes:`` line, so an IMPHASH would otherwise resurface as a spurious MD5. Only genuine file
    digests (:data:`_FILE_HASH_ALGOS`) are emitted; everything else here is deliberately excluded.
    """
    eventdata = _dig(source, "data", "win", "eventdata")
    eventdata = eventdata if isinstance(eventdata, dict) else {}
    excluded: set[str] = set()
    for key in ("hashes", "hash"):
        raw = eventdata.get(key)
        if not isinstance(raw, str):
            continue
        for part in raw.split(","):
            algo, sep, value = part.partition("=")
            if not sep or algo.strip().upper() in _FILE_HASH_ALGOS:
                continue
            detected = detect(value.strip())
            if detected.type is IndicatorType.FILE_HASH:
                excluded.add(detected.value)
    return excluded


def _structured_indicators(source: dict[str, Any]) -> list[tuple[str, str]]:
    """Indicators read from an alert's STRUCTURED fields — the real Sysmon/Windows data.

    Emits, only when actually present: file hashes from ``data.win.eventdata.hashes`` (and the
    singular ``hash``), the agent's IP from ``agent.ip`` (skipping loopback/unspecified), and the
    target-file / process-image PATHS as :data:`_FILE_PATH_TYPE`. Order: hashes, IP, paths.
    """
    out: list[tuple[str, str]] = []
    eventdata = _dig(source, "data", "win", "eventdata")
    eventdata = eventdata if isinstance(eventdata, dict) else {}

    # 1. Hashes — the key forensic pivot. Parse the "ALGO=VALUE,..." string; keep file digests only.
    for key in ("hashes", "hash"):
        raw = eventdata.get(key)
        if isinstance(raw, str):
            out.extend(_parse_sysmon_hashes(raw))

    # 2. Agent IP — a real host address (private LAN IPs are fine; loopback/unspecified are not).
    agent = source.get("agent")
    if isinstance(agent, dict):
        ip = agent.get("ip")
        if isinstance(ip, str) and ip.strip():
            detected = detect(ip.strip())
            if detected.type is IndicatorType.IP and not _is_non_routable_ip(detected.value):
                out.append((detected.value, detected.type.value))

    # 3. File artifacts — target file and process image PATHS. NOT network indicators: surfaced as
    #    file_path so the UI can show them, never coerced into a domain/URL.
    for key in ("targetFilename", "image"):
        path = eventdata.get(key)
        if isinstance(path, str) and path.strip():
            out.append((path.strip(), _FILE_PATH_TYPE))

    return out


def _parse_sysmon_hashes(raw: str) -> list[tuple[str, str]]:
    """Parse a Sysmon ``hashes`` string (``"MD5=..,SHA256=..,IMPHASH=.."``) into hash indicators.

    Splits the comma-separated ``ALGO=VALUE`` pairs and keeps only genuine FILE digests
    (:data:`_FILE_HASH_ALGOS`) — IMPHASH is dropped. Each value is confirmed and normalized by
    :func:`detect` (lower-cased), so a malformed pair is silently skipped rather than emitted wrong.
    """
    out: list[tuple[str, str]] = []
    for part in raw.split(","):
        algo, sep, value = part.partition("=")
        if not sep:
            continue
        if algo.strip().upper() not in _FILE_HASH_ALGOS:
            continue
        detected = detect(value.strip())
        if detected.type is IndicatorType.FILE_HASH:
            out.append((detected.value, detected.type.value))
    return out


def extract_indicators(text: str) -> list[dict[str, str]]:
    """Pull recognized indicators (IP/hash/domain/URL) out of *text*, deduped, in first-seen order.

    Each candidate substring is confirmed by :func:`detect`, which normalizes it and rejects
    non-indicators — so the type is detect's verdict, never a coarse-regex guess. A detected DOMAIN
    whose final label is a known FILE EXTENSION (``net.exe``, ``alerts.log`` …) is rejected: those
    are filenames, not hosts, and were the bulk of the old false-positive "domain" noise. Returns
    ``[{"value", "type"}, ...]``; an empty list when nothing recognizable is present.
    """
    seen: set[tuple[str, str]] = set()
    indicators: list[dict[str, str]] = []
    for regex in _CANDIDATE_RES:
        for match in regex.findall(text):
            detected = detect(match)
            if not detected.recognized:
                continue
            if detected.type is IndicatorType.DOMAIN and _is_filename_token(detected.value):
                continue
            key = (detected.value, detected.type.value)
            if key in seen:
                continue
            seen.add(key)
            indicators.append({"value": detected.value, "type": detected.type.value})
    return indicators


def _is_filename_token(value: str) -> bool:
    """True if *value*'s final dotted label is a known file extension (a filename, not a host)."""
    final_label = value.rstrip(".").rsplit(".", 1)[-1].lower()
    return final_label in _FILE_EXTENSIONS


def _is_non_routable_ip(value: str) -> bool:
    """True for loopback / unspecified addresses (127.0.0.1, ::1, 0.0.0.0) — not worth researching.

    Private LAN ranges (192.168/10/172.16) are intentionally NOT excluded: an agent's LAN IP is a
    genuine host identifier in the investigation.
    """
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return True
    return ip.is_loopback or ip.is_unspecified


def _alert_text(source: dict[str, Any]) -> str:
    """The free-text of an alert: ``full_log`` plus data fields, with the structured-hash keys gone.

    The ``data.win.eventdata`` hash keys are stripped before scanning so IMPHASH (a 32-hex value the
    hash regex would otherwise grab as a bogus MD5) can never leak in — the real file hashes come
    from :func:`_parse_sysmon_hashes` instead. Everything else in ``data`` (srcip, dstip, url, …) is
    still scanned.
    """
    parts: list[str] = []
    full_log = source.get("full_log") or source.get("message")
    if isinstance(full_log, str):
        parts.append(full_log)
    data = source.get("data")
    if data is not None:
        # Stringify the data (minus the structured hash fields) so nested network fields scan too.
        parts.append(json.dumps(_data_without_hash_fields(data), default=str))
    return "\n".join(parts)


def _data_without_hash_fields(data: object) -> object:
    """Return *data* with ``win.eventdata.hashes``/``hash`` removed, without mutating the original.

    Keeps IMPHASH (and the already-structured file hashes) out of the free-text scan. Any other
    shape is returned unchanged.
    """
    if not isinstance(data, dict):
        return data
    win = data.get("win")
    if not isinstance(win, dict):
        return data
    eventdata = win.get("eventdata")
    if not isinstance(eventdata, dict) or not ({"hashes", "hash"} & eventdata.keys()):
        return data
    trimmed = {k: v for k, v in eventdata.items() if k not in ("hashes", "hash")}
    return {**data, "win": {**win, "eventdata": trimmed}}


def _mitre(rule: dict[str, Any]) -> dict[str, list[str]] | None:
    """The rule's MITRE ATT&CK mapping (``id`` / ``tactic`` / ``technique``) as string lists.

    Wazuh emits these as arrays (occasionally a bare string); each is coerced to a clean ``list[str]``
    and only non-empty ones are kept. Returns ``None`` when the rule carries no MITRE block or none of
    the sub-fields have values — the mapping is surfaced ONLY when genuinely present, never invented.
    """
    raw = rule.get("mitre")
    if not isinstance(raw, dict):
        return None
    out: dict[str, list[str]] = {}
    for key in ("id", "tactic", "technique"):
        values = _as_str_list(raw.get(key))
        if values:
            out[key] = values
    return out or None


def _as_str_list(value: object) -> list[str]:
    """Coerce a MITRE sub-field to a list of non-empty strings (accepts a list or a single string)."""
    if isinstance(value, str):
        return [value.strip()] if value.strip() else []
    if isinstance(value, list):
        return [str(v).strip() for v in value if str(v).strip()]
    return []


def _dig(obj: object, *keys: str) -> object:
    """Walk nested dict *keys*, returning ``None`` at the first non-dict / missing step."""
    for key in keys:
        if not isinstance(obj, dict):
            return None
        obj = obj.get(key)
    return obj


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
