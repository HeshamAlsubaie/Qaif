"""Chain-of-custody hash chain: append entries and re-verify them (R3/R10).

Every custody entry is linked into a per-evidence, tamper-evident hash chain.
Appending is the *only* mutation the chain permits; the database refuses UPDATE
and DELETE (migration ``0004``), and this module never attempts either. The value
of a chain is that it can be re-verified years later, in a courtroom, from the
stored rows alone — so the one thing that must be pinned down without ambiguity
is exactly which bytes are hashed.

Canonical serialization (version ``qaif.coc.v1``)
------------------------------------------------
An entry's *content* is the tuple ``(evidence_id, case_id, action, actor,
recorded_at, details)``. It is serialized to bytes as follows, and this layout is
frozen: changing it silently invalidates every previously written chain.

* The content is encoded as a **JSON object** with these keys and no others::

      {"action", "actor", "case_id", "details", "evidence_id",
       "recorded_at", "schema"}

* ``schema`` is the constant ``"qaif.coc.v1"`` — a domain/version tag so a future
  format change is distinguishable and can never be confused with v1 bytes.
* Keys are emitted in **sorted (lexicographic) order** (``sort_keys=True``), with
  **no whitespace** (``separators=(",", ":")``) and **non-ASCII left literal**
  (``ensure_ascii=False``), then encoded **UTF-8**. Two equal entries therefore
  serialize to identical bytes regardless of dict construction order.
* ``evidence_id`` and ``case_id`` are JSON integers.
* ``action`` and ``actor`` are JSON strings.
* ``recorded_at`` is the timestamp **normalized to UTC** and formatted with fixed
  width ``"%Y-%m-%dT%H:%M:%S.%fZ"`` (always 6 fractional digits, always a literal
  ``Z``). Normalizing here means the hash is independent of the offset the caller
  happened to pass; the same instant always hashes the same way.
* ``details`` is the JSON string when present and JSON ``null`` when absent —
  ``None`` and ``""`` are distinct inputs and hash differently.

The **entry hash** is::

    entry_hash = sha256( prev_hash_ascii + b"\\n" + canonical_content_utf8 )

expressed as lowercase hex. ``prev_hash`` is the previous entry's ``entry_hash``,
or, for the first entry, the **genesis** value :func:`genesis_prev_hash` — a
per-evidence constant derived from the evidence id, never NULL. Binding the
genesis to the evidence id means an entry from one evidence item cannot be
spliced in as the first entry of another.

Ordering is carried by the chain itself: each ``prev_hash`` must equal the
predecessor's ``entry_hash``. :func:`verify_chain` walks entries in id order and
reports the first index whose link or content hash does not reproduce — deletion
of a middle entry, a tampered field, or a forged prepended entry all surface as a
break at a named index.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from datetime import UTC, datetime

from sqlalchemy import select, text
from sqlalchemy.orm import Session

from core.contracts.common import require_utc

from .models import ChainOfCustody, CustodyAction

# Frozen canonical-format tag. NEVER change the meaning of an existing value;
# a new layout gets a new tag so old chains stay verifiable under their own tag.
_CHAIN_SCHEMA = "qaif.coc.v1"

# Genesis domain separator. The first entry's prev_hash is bound to the evidence
# id so a genuine entry cannot be replayed as another item's genesis.
_GENESIS_DOMAIN = "qaif.chain_of_custody.genesis.v1"

# Fixed-width UTC rendering of recorded_at: 6 fractional digits, literal Z.
_TS_FORMAT = "%Y-%m-%dT%H:%M:%S.%fZ"


def genesis_prev_hash(evidence_id: int) -> str:
    """Return the defined genesis ``prev_hash`` for *evidence_id* (never NULL).

    Deterministic and per-evidence: ``sha256(domain | evidence_id)``. Because the
    first entry's ``prev_hash`` is this defined value rather than NULL, there is no
    "NULL means first" ambiguity for an attacker to exploit, and a forged first
    entry for one evidence item cannot reuse another item's genesis.
    """
    return hashlib.sha256(f"{_GENESIS_DOMAIN}|{evidence_id}".encode("ascii")).hexdigest()


def _canonical_recorded_at(value: datetime) -> str:
    """Render *value* as the fixed-width UTC string used in the canonical form."""
    return require_utc(value).strftime(_TS_FORMAT)


def canonical_content(
    *,
    evidence_id: int,
    case_id: int,
    action: str,
    actor: str,
    recorded_at: datetime,
    details: str | None,
) -> bytes:
    """Serialize an entry's content to its canonical bytes (see module docstring).

    The output is stable: equal inputs always yield byte-identical output, and it
    is the exact preimage (minus ``prev_hash``) fed to :func:`compute_entry_hash`.
    """
    payload = {
        "schema": _CHAIN_SCHEMA,
        "evidence_id": evidence_id,
        "case_id": case_id,
        "action": action,
        "actor": actor,
        "recorded_at": _canonical_recorded_at(recorded_at),
        "details": details,
    }
    return json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")


def compute_entry_hash(prev_hash: str, content: bytes) -> str:
    """Return ``sha256(prev_hash_ascii + b"\\n" + content)`` as lowercase hex."""
    digest = hashlib.sha256()
    digest.update(prev_hash.encode("ascii"))
    digest.update(b"\n")
    digest.update(content)
    return digest.hexdigest()


def append_custody_entry(
    session: Session,
    *,
    evidence_id: int,
    case_id: int,
    action: CustodyAction,
    actor: str,
    recorded_at: datetime | None = None,
    details: str | None = None,
) -> ChainOfCustody:
    """Append one custody entry for *evidence_id*, linked into its hash chain.

    Computes ``prev_hash`` from the current tail of the chain (or the genesis for
    the first entry) and ``entry_hash`` over the canonical content, then INSERTs —
    the only mutation the append-only table permits. ``recorded_at`` defaults to
    now (UTC); it is the platform's own bookkeeping instant, so it has no R8
    companion.

    Appends for a given evidence item are serialized with a transaction-scoped
    advisory lock, so two concurrent writers cannot read the same tail and fork
    the chain (which would later verify as a break). The caller owns the
    transaction; the entry persists only if that transaction commits.
    """
    if recorded_at is None:
        recorded_at = datetime.now(UTC)

    # Serialize appends per evidence for the life of this transaction. Without it,
    # two writers could both read tail T and both link prev_hash=T, forking the
    # chain. The lock is released automatically at commit/rollback.
    session.execute(text("SELECT pg_advisory_xact_lock(:key)"), {"key": evidence_id})

    tail = session.scalar(
        select(ChainOfCustody)
        .where(ChainOfCustody.evidence_id == evidence_id)
        .order_by(ChainOfCustody.id.desc())
        .limit(1)
    )
    prev_hash = tail.entry_hash if tail is not None else genesis_prev_hash(evidence_id)

    action_value = action.value
    content = canonical_content(
        evidence_id=evidence_id,
        case_id=case_id,
        action=action_value,
        actor=actor,
        recorded_at=recorded_at,
        details=details,
    )
    entry = ChainOfCustody(
        case_id=case_id,
        evidence_id=evidence_id,
        action=action_value,
        actor=actor,
        recorded_at=recorded_at,
        details=details,
        prev_hash=prev_hash,
        entry_hash=compute_entry_hash(prev_hash, content),
    )
    session.add(entry)
    session.flush()
    return entry


@dataclass(frozen=True)
class ChainVerificationReport:
    """The result of walking one evidence item's custody chain.

    Not a boolean: when ``valid`` is False, ``broken_index`` is the 0-based
    position (in id order) of the first entry that failed, ``broken_entry_id`` is
    its primary key, and ``reason`` states whether the *link* (``prev_hash``) or
    the *content* (``entry_hash``) failed to reproduce.
    """

    evidence_id: int
    valid: bool
    entries_checked: int
    broken_index: int | None = None
    broken_entry_id: int | None = None
    reason: str | None = None


def verify_chain(session: Session, evidence_id: int) -> ChainVerificationReport:
    """Walk *evidence_id*'s custody chain and report validity in detail (R3).

    Entries are read in ascending id order. For each entry the ``prev_hash`` must
    equal the expected link (the genesis for the first entry, otherwise the
    predecessor's ``entry_hash``), and the recomputed ``entry_hash`` must match the
    stored one. The first failure is reported with its index and cause; an empty
    chain is reported valid with ``entries_checked == 0``.

    A tampered field breaks the content hash at that entry; a deleted middle entry
    breaks the *next* entry's link; a forged prepended entry breaks the link of the
    real first entry that follows it.
    """
    entries = list(
        session.scalars(
            select(ChainOfCustody)
            .where(ChainOfCustody.evidence_id == evidence_id)
            .order_by(ChainOfCustody.id.asc())
        ).all()
    )

    expected_prev = genesis_prev_hash(evidence_id)
    for index, entry in enumerate(entries):
        if entry.prev_hash != expected_prev:
            link = "the genesis value" if index == 0 else "the previous entry's hash"
            reason = (
                f"prev_hash discontinuity at index {index} (entry id {entry.id}): "
                f"prev_hash is {entry.prev_hash!r} but the chain expected {expected_prev!r} "
                f"({link}) — a preceding entry was deleted, reordered, or forged"
            )
            return ChainVerificationReport(
                evidence_id=evidence_id,
                valid=False,
                entries_checked=len(entries),
                broken_index=index,
                broken_entry_id=entry.id,
                reason=reason,
            )

        recomputed = compute_entry_hash(
            entry.prev_hash,
            canonical_content(
                evidence_id=entry.evidence_id,
                case_id=entry.case_id,
                action=entry.action,
                actor=entry.actor,
                recorded_at=entry.recorded_at,
                details=entry.details,
            ),
        )
        if recomputed != entry.entry_hash:
            reason = (
                f"entry_hash mismatch at index {index} (entry id {entry.id}): "
                f"content hashes to {recomputed!r} but the stored entry_hash is "
                f"{entry.entry_hash!r} — this entry's fields were tampered with"
            )
            return ChainVerificationReport(
                evidence_id=evidence_id,
                valid=False,
                entries_checked=len(entries),
                broken_index=index,
                broken_entry_id=entry.id,
                reason=reason,
            )

        expected_prev = entry.entry_hash

    return ChainVerificationReport(
        evidence_id=evidence_id,
        valid=True,
        entries_checked=len(entries),
    )
