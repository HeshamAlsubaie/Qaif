"""Parse Suricata ``eve.json`` alert events into typed records.

``eve.json`` is newline-delimited JSON with mixed ``event_type`` values; only
``alert`` events are extracted. Each alert's ``timestamp`` is ISO-8601 with an
explicit offset (Suricata's native form) — converted to UTC with its zone
companion in the module (R8).

An alert is a *confirmed fact about what the ruleset matched* — not a claim that
the traffic was malicious. The module keeps that distinction in the Finding text;
this parser only extracts what Suricata reported.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class SuricataAlert:
    timestamp: str
    signature_id: int
    signature: str
    severity: int | None
    category: str | None
    src_ip: str | None
    dest_ip: str | None


def read_alerts(path: Path) -> list[SuricataAlert]:
    """Read alert events from *eve.json* (raises on a malformed line)."""
    alerts: list[SuricataAlert] = []
    with path.open("r", encoding="utf-8") as handle:
        for line in handle:
            stripped = line.strip()
            if not stripped:
                continue
            record = json.loads(stripped)
            if record.get("event_type") != "alert":
                continue
            alert = record.get("alert") or {}
            signature_id = alert.get("signature_id")
            timestamp = record.get("timestamp")
            if not isinstance(signature_id, int) or not isinstance(timestamp, str):
                continue
            alerts.append(
                SuricataAlert(
                    timestamp=timestamp,
                    signature_id=signature_id,
                    signature=str(alert.get("signature", "")),
                    severity=alert.get("severity")
                    if isinstance(alert.get("severity"), int)
                    else None,
                    category=alert.get("category")
                    if isinstance(alert.get("category"), str)
                    else None,
                    src_ip=record.get("src_ip") if isinstance(record.get("src_ip"), str) else None,
                    dest_ip=record.get("dest_ip")
                    if isinstance(record.get("dest_ip"), str)
                    else None,
                )
            )
    return alerts
