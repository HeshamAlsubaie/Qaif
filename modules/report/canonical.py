"""Canonical JSON + the report integrity hash — the tamper-evidence of the record of record.

The report JSON is CANONICAL: UTF-8, keys in sorted order, compact separators, no incidental
whitespace. The same case with the same generation metadata therefore serializes to identical bytes
and a reproducible SHA-256, so a verifier (or opposing expert) can recompute the report's integrity
hash and revalidate that nothing was altered.

The integrity hash covers the whole report EXCEPT the ``integrity`` object itself (a hash cannot
contain itself). To verify: drop ``integrity``, canonicalize, SHA-256, compare — implemented in
:func:`verify_report`.
"""

from __future__ import annotations

import hashlib
import json
from typing import Any

INTEGRITY_ALGORITHM = "sha256"
_CANONICAL_FORM = (
    "utf-8 JSON, keys sorted, compact separators, over the report body excluding 'integrity'"
)


def canonical_bytes(value: Any) -> bytes:  # noqa: ANN401 (report body is arbitrary JSON)
    """Serialize *value* to canonical bytes: sorted keys, compact, UTF-8, deterministic."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode(
        "utf-8"
    )


def compute_integrity_hash(body: dict[str, Any]) -> str:
    """SHA-256 (hex) of the canonical serialization of *body* (the report minus ``integrity``)."""
    return hashlib.sha256(canonical_bytes(body)).hexdigest()


def attach_integrity(body: dict[str, Any]) -> dict[str, Any]:
    """Return *body* with an ``integrity`` object carrying its reproducible SHA-256."""
    digest = compute_integrity_hash(body)
    result = dict(body)
    result["integrity"] = {
        "algorithm": INTEGRITY_ALGORITHM,
        "hash": digest,
        "canonical_form": _CANONICAL_FORM,
    }
    return result


def verify_report(report: dict[str, Any]) -> tuple[bool, str]:
    """Recompute the report's integrity hash and compare it to the embedded one.

    Returns ``(ok, detail)``. This is exactly what an independent verifier runs: strip the
    ``integrity`` object, canonicalize the remainder, SHA-256 it, and check ``integrity.hash``.
    """
    integrity = report.get("integrity")
    if not isinstance(integrity, dict) or "hash" not in integrity:
        return False, "report carries no integrity hash"
    body = {key: value for key, value in report.items() if key != "integrity"}
    recomputed = compute_integrity_hash(body)
    claimed = integrity.get("hash")
    if recomputed != claimed:
        return False, f"integrity hash mismatch: recomputed {recomputed}, claimed {claimed}"
    return True, "integrity hash verified"


def render_json(report: dict[str, Any]) -> bytes:
    """Serialize the full report (with ``integrity``) to canonical bytes — the JSON artifact."""
    return canonical_bytes(report)
