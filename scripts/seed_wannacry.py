"""Seed a SECOND rich demo case — the WannaCry (2017) incident, reconstructed from PUBLIC data.

Purpose
-------
A companion to :mod:`scripts.seed_case` (which seeds the synthetic C2 case ``700001``, left
untouched here). This seeds case ``700020``: the real, public WannaCry outbreak reconstructed so
every built console view has genuine data to show — but honest about MIXED PROVENANCE.

PUBLIC-DATA RECONSTRUCTION — the honesty contract
-------------------------------------------------
Two clearly-labelled, never-conflated kinds of data:

1. **Evidence with GENUINE custody** — a few BENIGN stand-in text files (descriptions of the
   reconstructed evidence, NOT the malware), hashed with a REAL QAIF-computed SHA-256 over their own
   bytes (R2) and sealed with an append-only ACQUIRED→ANALYZED custody chain (R3). These demonstrate
   Evidence/custody truthfully; each is labelled "benign stand-in file — real QAIF-computed hash;
   NOT the WannaCry binary". No custody origin is ever fabricated for a published hash.
2. **PUBLISHED WannaCry INDICATORS as REFERENCE entities** (NOT custody-hashed evidence), marked
   ``published indicator (public reporting), not QAIF-collected``: CVE-2017-0144 (EternalBlue), the
   documented sample SHA-256, the kill-switch domain, published Tor C2 IPs, and the three public
   ransom BTC wallets. They populate the CVE/IOC/IP/Crypto/Graph views as references — with no faked
   custody.

The mixed provenance is EXPLICIT, not only in the title: the case-genesis custody event (the opening
rationale) carries the ``PUBLIC-DATA RECONSTRUCTION`` label, a confirmed provenance-notice finding
restates it, the R10 audit row records it, and every published-indicator entity carries a
per-artifact provenance marker in its attributes — so a genuine (benign) hash can never be mistaken
for a QAIF-collected one. Attribution to Lazarus Group is PROBABILISTIC (R4), never confirmed.

What each view gets (built views only)
--------------------------------------
* **CVE** — CVE-2017-0144 (EternalBlue) as a confirmed finding + a MitreTechnique entity with its
  CVSS/KEV facts. (The per-case CVE *view* is not a built surface — ``/cves`` is a case-INDEPENDENT
  Stage-C lookup — so the CVE is represented in Findings/Graph, and searchable via ``/cves``.)
* **IOC search / IPs** — the published sample hash, kill-switch domain, and Tor C2 IPs as entities.
* **Crypto** — the three real ransom BTC wallets as Wallet entities (Graph). The per-case crypto
  funds-flow VIEW stays EMPTY on purpose: it shows only trace wallets (module ``analysis.crypto`` +
  a per-hop ``distance_hops`` marker), and NO hops are fabricated. A live BTC trace is available
  via the crypto module (bitcoin.py / Blockstream), which would populate it later.
* **Threats/Diamond** — Lazarus (probabilistic ThreatActor), WannaCry MalwareFamily + MITRE T1210/
  T1486, the reconstructed VictimOrg, and the IP/Domain infrastructure — all four Diamond vertices,
  attribution probabilistic.
* **Timeline** — the 12 May 2017 outbreak (UTC, second precision) plus two day-precision darkweb
  references on 13 May, seeded so the REAL cross-source/tz geometry surfaces ALL FOUR ambiguity
  kinds (assumed_tz / tie / clock_skew / precision_overlap). UTC axis + original tz preserved (R8).
* **Findings** — confirmed (the factual public record) vs probabilistic (attribution, inferences),
  in SEPARATE tables (R4).
* **Graph / Report** — fed by all the above. The **Board** is analyst scratch (client-side) and is
  intentionally empty.

Idempotency, config
-------------------
Get-or-create per row (INSERT-only, R3-safe) exactly like :mod:`scripts.seed_case`: a re-run appends
only missing rows and NEVER re-appends custody. Runs offline (real timeline reconciliation + graph
projection use the platform's own code paths). All connection settings come from the environment
(R7). Run with ``python -m scripts.seed_wannacry``.
"""

from __future__ import annotations

import hashlib
import os
import sys
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from core.audit.log import record_audit
from core.cases.models import Case
from core.db.models import (
    AiSuggestion,
    Entity,
    Evidence,
    Finding,
    ProbabilisticFinding,
    Relationship,
)
from core.db.session import engine_from_url as _engine_from_url
from core.db.session import session_factory
from core.evidence.custody import append_custody_entry
from core.evidence.models import CustodyAction
from modules.correlation.timeline import (
    AMBIGUITY_ASSUMED_TZ,
    AMBIGUITY_CLOCK_SKEW,
    AMBIGUITY_PRECISION_OVERLAP,
    AMBIGUITY_TIE,
    CorrelationTimelineModule,
    PostgresTimelineSource,
    TimelineConfig,
    TimelineResult,
)
from scripts._env import load_env

# ---------------------------------------------------------------------------
# The second fixed demo case — WannaCry, reconstructed from public data. Distinct from 700001.
# ---------------------------------------------------------------------------
WANNACRY_CASE_ID = 700020
WANNACRY_CASE_NUMBER = "QAIF-WANNACRY-2017-001"
WANNACRY_CASE_TITLE = "WannaCry (2017) — public-data reconstruction"
# Sensitivity is genuinely public — every indicator is from public reporting. The mixed-provenance
# LABEL lives in the genesis custody + provenance finding + audit + per-entity attributes (below).
_CLASSIFICATION = "public"

_SEED_ACTOR = "scripts.seed_wannacry"

# The case-level provenance label + full note. Surfaced in the case record (not only the title) via
# the case-genesis custody event, a confirmed provenance-notice finding, and the R10 audit row.
_PROVENANCE_LABEL = "PUBLIC-DATA RECONSTRUCTION"
_PROVENANCE_NOTE = (
    "PUBLIC-DATA RECONSTRUCTION. The indicators are REAL and PUBLIC (CVE-2017-0144 / EternalBlue, "
    "the documented WannaCry sample hash, the kill-switch domain, published Tor C2 IPs, and the "
    "three public ransom BTC wallets), but the case STRUCTURE, chain of custody, and investigator "
    "actions are RECONSTRUCTED for demonstration. Evidence items are BENIGN stand-in files with a "
    "real QAIF-computed SHA-256 (R2) — NOT the malware; published indicators are labelled "
    "references with NO QAIF custody origin; attribution to Lazarus Group is PROBABILISTIC (R4), "
    "never confirmed."
)

# The per-artifact marker on every published-indicator entity, so a published reference is never
# read as a QAIF-collected artifact.
_REF_PROVENANCE = "published indicator (public reporting), not QAIF-collected"

# The synthetic timezone marker meaning "the source recorded no timezone" (drives assumed_tz). It is
# one of the timeline module's assumed-tz markers, so storing it is the honest way to say "unknown"
# without inventing a zone (R8) — the reconciler surfaces it as a genuine ambiguity.
_TZ_UNRECORDED = "unknown"
_TZ_UTC = "UTC"

# Day 1 — the outbreak day (all times UTC, second precision unless a source is coarser; R8).
_D1: tuple[int, int, int] = (2017, 5, 12)
# Day 2 — the two darkweb (day-precision) references live here ALONE, so their day-wide windows
# overlap only each other (one precision_overlap pair), never the day-1 second-precision events.
_D2: tuple[int, int, int] = (2017, 5, 13)


def _at(year: int, month: int, day: int, hour: int, minute: int, second: int = 0) -> datetime:
    """A tz-aware UTC instant (R8: everything is stored/compared in UTC)."""
    return datetime(year, month, day, hour, minute, second, tzinfo=UTC)


def _database_url() -> str:
    """The Postgres URL from the environment (R7); prefers the owner connection."""
    url = os.environ.get("DATABASE_URL") or os.environ.get("APP_DATABASE_URL")
    if not url:
        raise SystemExit(
            "no database URL in the environment: set DATABASE_URL (preferred) or APP_DATABASE_URL "
            "(R7 — never hardcode a connection string)"
        )
    return url


# ---------------------------------------------------------------------------
# get-or-create helpers — INSERT-only idempotency (R3-safe). Each returns whether it created a row.
# ---------------------------------------------------------------------------


def _ensure_case(session: Session) -> bool:
    """Create the case root if absent (matched by id or unique case_number). Returns created?.

    On creation ONLY, writes the case-GENESIS custody event (``evidence_id=None``) whose details
    carry the PUBLIC-DATA RECONSTRUCTION provenance — the opening rationale, in the custody record
    itself (not only the title). Custody is append-only (R3), so this is written once, never re-run.
    """
    if session.get(Case, WANNACRY_CASE_ID) is not None:
        return False
    if session.scalar(select(Case).where(Case.case_number == WANNACRY_CASE_NUMBER)) is not None:
        return False
    opened_at = _at(*_D1, 8, 0)
    session.add(
        Case(
            id=WANNACRY_CASE_ID,
            case_number=WANNACRY_CASE_NUMBER,
            title=WANNACRY_CASE_TITLE,
            classification=_CLASSIFICATION,
            opened_at=opened_at,
            opened_by=_SEED_ACTOR,
        )
    )
    session.flush()
    append_custody_entry(
        session,
        evidence_id=None,
        case_id=WANNACRY_CASE_ID,
        action=CustodyAction.ACQUIRED,
        actor=_SEED_ACTOR,
        recorded_at=opened_at,
        details=f"case opened: {_PROVENANCE_NOTE}",
    )
    return True


def _get_or_create_evidence(
    session: Session,
    *,
    filename: str,
    evidence_type: str,
    sha256: str,
    size_bytes: int,
    acquired_at: datetime,
    acquired_by: str,
    source_description: str,
    custody: list[tuple[CustodyAction, str, datetime]],
) -> tuple[Evidence, bool]:
    """Get (by case+sha256) or create an evidence row. Custody is written ONLY on creation (R3).

    The SHA-256 is the natural key (R2): a re-run finds the same acquired object and never re-adds
    its custody chain — append-only custody would reject a second ACQUIRED anyway.
    """
    existing = session.scalar(
        select(Evidence).where(Evidence.case_id == WANNACRY_CASE_ID, Evidence.sha256 == sha256)
    )
    if existing is not None:
        return existing, False
    ev = Evidence(
        case_id=WANNACRY_CASE_ID,
        original_filename=filename,
        evidence_type=evidence_type,
        sha256=sha256,
        size_bytes=size_bytes,
        storage_uri=f"s3://qaif-demo/{filename}",
        storage_version_id=f"ver-{sha256[:8]}",
        acquired_at=acquired_at,
        acquired_at_original_tz=_TZ_UTC,
        acquired_by=acquired_by,
        source_description=source_description,
    )
    session.add(ev)
    session.flush()
    for action, actor, recorded_at in custody:
        append_custody_entry(
            session,
            evidence_id=ev.id,
            case_id=WANNACRY_CASE_ID,
            action=action,
            actor=actor,
            recorded_at=recorded_at,
        )
    return ev, True


def _get_or_create_entity(
    session: Session,
    *,
    entity_type: str,
    value: str,
    first_seen: datetime,
    source_module: str,
    confidence: float | None,
    original_tz: str = _TZ_UTC,
    attributes: dict[str, Any] | None = None,
) -> tuple[Entity, bool]:
    """Get (by case+type+normalized_value) or create an entity. ``confidence`` decides tier (R4).

    ``normalized_value`` equals ``value`` here (these values are already canonical for the seed);
    unique key ``(case, type, normalized_value)`` makes creation idempotent. ``last_seen`` is set
    equal to ``first_seen`` so each entity contributes exactly one, predictable timeline event.
    """
    existing = session.scalar(
        select(Entity).where(
            Entity.case_id == WANNACRY_CASE_ID,
            Entity.entity_type == entity_type,
            Entity.normalized_value == value,
        )
    )
    if existing is not None:
        return existing, False
    ent = Entity(
        case_id=WANNACRY_CASE_ID,
        entity_type=entity_type,
        value=value,
        normalized_value=value,
        first_seen=first_seen,
        first_seen_original_tz=original_tz,
        last_seen=first_seen,
        last_seen_original_tz=original_tz,
        source_module=source_module,
        attributes=attributes or {},
        confidence=confidence,
    )
    session.add(ent)
    session.flush()
    return ent, True


def _ensure_relationship(
    session: Session,
    *,
    source_id: int,
    target_id: int,
    rel_type: str,
    observed_at: datetime,
    source_module: str,
    evidence_id: int,
    confidence: float | None,
) -> bool:
    """Create a relationship if no matching (case, source, target, rel_type) edge exists (R4)."""
    existing = session.scalar(
        select(Relationship).where(
            Relationship.case_id == WANNACRY_CASE_ID,
            Relationship.source_entity_id == source_id,
            Relationship.target_entity_id == target_id,
            Relationship.rel_type == rel_type,
        )
    )
    if existing is not None:
        return False
    session.add(
        Relationship(
            case_id=WANNACRY_CASE_ID,
            source_entity_id=source_id,
            target_entity_id=target_id,
            rel_type=rel_type,
            observed_at=observed_at,
            observed_at_original_tz=_TZ_UTC,
            source_module=source_module,
            evidence_id=evidence_id,
            confidence=confidence,
        )
    )
    return True


def _ensure_finding(
    session: Session,
    *,
    evidence_id: int,
    module_id: str,
    severity: str,
    title: str,
    description: str,
    observed_at: datetime,
) -> bool:
    """Create a CONFIRMED finding (R4: no confidence) if none with this (case, title) exists."""
    existing = session.scalar(
        select(Finding).where(Finding.case_id == WANNACRY_CASE_ID, Finding.title == title)
    )
    if existing is not None:
        return False
    session.add(
        Finding(
            case_id=WANNACRY_CASE_ID,
            evidence_id=evidence_id,
            module_id=module_id,
            severity=severity,
            title=title,
            description=description,
            observed_at=observed_at,
            observed_at_original_tz=_TZ_UTC,
        )
    )
    return True


def _ensure_probabilistic_finding(
    session: Session,
    *,
    evidence_id: int,
    module_id: str,
    severity: str,
    title: str,
    description: str,
    observed_at: datetime,
    confidence: float,
    method_description: str,
    limitations: str,
) -> bool:
    """Create a PROBABILISTIC finding (separate table, R4) if none with this (case,title) exists."""
    existing = session.scalar(
        select(ProbabilisticFinding).where(
            ProbabilisticFinding.case_id == WANNACRY_CASE_ID,
            ProbabilisticFinding.title == title,
        )
    )
    if existing is not None:
        return False
    session.add(
        ProbabilisticFinding(
            case_id=WANNACRY_CASE_ID,
            evidence_id=evidence_id,
            module_id=module_id,
            severity=severity,
            title=title,
            description=description,
            observed_at=observed_at,
            observed_at_original_tz=_TZ_UTC,
            confidence=confidence,
            method_description=method_description,
            limitations=limitations,
        )
    )
    return True


def _ensure_suggestion(
    session: Session,
    *,
    prompt_hash: str,
    output_text: str,
    reasoning: str,
    cited_evidence_ids: list[int],
    created_at: datetime,
) -> bool:
    """Create a PENDING AI suggestion (R6 queue) if none with this (case, prompt_hash) exists."""
    existing = session.scalar(
        select(AiSuggestion).where(
            AiSuggestion.case_id == WANNACRY_CASE_ID, AiSuggestion.prompt_hash == prompt_hash
        )
    )
    if existing is not None:
        return False
    session.add(
        AiSuggestion(
            case_id=WANNACRY_CASE_ID,
            prompt_hash=prompt_hash,
            output_text=output_text,
            cited_evidence_ids=cited_evidence_ids,
            provider="groq",
            model_name="oss-120b",
            model_version="groq:oss-120b",
            reasoning=reasoning,
            created_at=created_at,
            status="pending",
        )
    )
    return True


# ---------------------------------------------------------------------------
# The reconstructed case, declared as data and built through the get-or-create helpers.
# ---------------------------------------------------------------------------


@dataclass
class _Seeded:
    """The entities/evidence created-or-found, keyed for relationship/finding wiring."""

    evidence: dict[str, Evidence]
    entities: dict[str, Entity]
    inserted: int


@dataclass(frozen=True)
class _Benign:
    """A benign stand-in evidence file — hashed for a REAL R2 SHA-256 over its own bytes."""

    key: str
    filename: str
    evidence_type: str
    content: bytes
    acquired_at: datetime


# Benign stand-in files. Their bytes are hashed with SHA-256 for a REAL, QAIF-computed R2 hash —
# these are NOT the malware; each is a short text description of the reconstructed evidence.
_BENIGN_FILES: tuple[_Benign, ...] = (
    _Benign(
        key="network",
        filename="wannacry-recon-network-summary.txt",
        evidence_type="note",
        content=(
            b"QAIF PUBLIC-DATA RECONSTRUCTION - WannaCry (2017)\n"
            b"BENIGN stand-in file. NOT the WannaCry binary.\n"
            b"Reconstructed network summary: SMBv1 (445/tcp) self-propagation via EternalBlue "
            b"(MS17-010 / CVE-2017-0144); pre-encryption HTTP check of the kill-switch domain.\n"
        ),
        acquired_at=_at(*_D1, 7, 0),
    ),
    _Benign(
        key="host",
        filename="wannacry-recon-host-triage.txt",
        evidence_type="note",
        content=(
            b"QAIF PUBLIC-DATA RECONSTRUCTION - WannaCry (2017)\n"
            b"BENIGN stand-in file. NOT the WannaCry binary.\n"
            b"Reconstructed host triage: files encrypted (.WNCRY), @WanaDecryptor@ ransom note "
            b"demanding Bitcoin (Data Encrypted for Impact / T1486).\n"
        ),
        acquired_at=_at(*_D1, 7, 5),
    ),
    _Benign(
        key="ioc",
        filename="wannacry-recon-ioc-manifest.txt",
        evidence_type="note",
        content=(
            b"QAIF PUBLIC-DATA RECONSTRUCTION - WannaCry (2017)\n"
            b"BENIGN stand-in file. NOT the WannaCry binary.\n"
            b"Published-IOC manifest (references, public reporting): sample SHA-256, kill-switch "
            b"domain, Tor C2 IPs, three ransom BTC wallets, CVE-2017-0144.\n"
        ),
        acquired_at=_at(*_D1, 7, 10),
    ),
)


def _seed_evidence(session: Session) -> tuple[dict[str, Evidence], int]:
    """Benign stand-in evidence, each with a REAL SHA-256 (R2) + ACQUIRED→ANALYZED custody (R3).

    The SHA-256 is computed over the file's own bytes here, so it is a genuine QAIF-computed hash —
    the honest way to demonstrate custody without ever hashing (or possessing) the real malware.
    """
    inserted = 0
    evidence: dict[str, Evidence] = {}
    for spec in _BENIGN_FILES:
        sha256 = hashlib.sha256(spec.content).hexdigest()
        ev, created = _get_or_create_evidence(
            session,
            filename=spec.filename,
            evidence_type=spec.evidence_type,
            sha256=sha256,
            size_bytes=len(spec.content),
            acquired_at=spec.acquired_at,
            acquired_by=_SEED_ACTOR,
            source_description=(
                "benign stand-in file — real QAIF-computed hash; NOT the WannaCry binary "
                "(PUBLIC-DATA RECONSTRUCTION)"
            ),
            custody=[
                (CustodyAction.ACQUIRED, _SEED_ACTOR, spec.acquired_at + timedelta(minutes=10)),
                (CustodyAction.ANALYZED, "analyst", _at(*_D1, 8, 30)),
            ],
        )
        evidence[spec.key] = ev
        inserted += int(created)
    return evidence, inserted


@dataclass(frozen=True)
class _EntSpec:
    """One entity to seed. ``attributes`` carries the per-artifact provenance marker."""

    key: str
    entity_type: str
    value: str
    first_seen: datetime
    source_module: str
    confidence: float | None
    original_tz: str = _TZ_UTC
    attributes: dict[str, Any] | None = None


def _ref(note: str, **extra: object) -> dict[str, Any]:
    """A published-reference attribute bag: the standard marker plus an artifact-specific note."""
    return {"provenance": _REF_PROVENANCE, "note": note, **extra}


# The reconstructed entity network. Event times are chosen so the timeline surfaces EXACTLY the four
# ambiguities and no accidental extras (mirroring seed_case's geometry):
#   * tie          — the 07:44:00 pair shares an identical UTC instant (both second precision);
#   * assumed_tz   — the 07:44:00 IP's source recorded no tz (original_tz='unknown');
#   * clock_skew   — the 15:03:00 / 15:03:01 pair is a 1 s cross-source gap (< the 2 s threshold);
#   * precision_overlap — two day-precision darkweb refs on day 2 share a window, alone.
# Every other event is >= 60 s from its neighbours, so no unintended pair is ambiguous.
_ENTITIES: tuple[_EntSpec, ...] = (
    # -- tie + assumed_tz pair (identical UTC; the IP's source recorded no tz) --------------------
    _EntSpec(
        key="filehash",
        entity_type="FileHash",
        value="ed01ebfbc9eb5bbea545af4d01bf5f1071661840480439c6e5babe8e080e41aa",  # noqa: E501  # pragma: allowlist secret
        first_seen=_at(*_D1, 7, 44, 0),
        source_module="analysis.sandbox",
        confidence=None,
        attributes=_ref("published WannaCry sample SHA-256 (public reporting)"),
    ),
    _EntSpec(
        key="ip1",
        entity_type="IP",
        value="197.231.221.211",
        first_seen=_at(*_D1, 7, 44, 0),
        source_module="analysis.osint",
        confidence=0.5,
        original_tz=_TZ_UNRECORDED,
        attributes=_ref("published WannaCry-associated Tor C2 node IP (public IOC reporting)"),
    ),
    # -- capability: MITRE techniques (confirmed public record) ----------------------------------
    _EntSpec(
        key="t1210",
        entity_type="MitreTechnique",
        value="T1210 Exploitation of Remote Services (EternalBlue / SMBv1 / MS17-010)",
        first_seen=_at(*_D1, 8, 0),
        source_module="analysis.ioc",
        confidence=None,
        attributes={
            "provenance": "public (NVD / CISA-KEV / MITRE ATT&CK)",
            "cve": "CVE-2017-0144",
            "cvss_v3_base": 8.1,
            "cvss_v3_severity": "HIGH",
            "cisa_kev": True,
        },
    ),
    # -- victim (reconstructed profile; the diamond's confirmed victim vertex) -------------------
    _EntSpec(
        key="victim",
        entity_type="VictimOrg",
        value="NHS England (public reporting; reconstructed case profile)",
        first_seen=_at(*_D1, 8, 15),
        source_module="analysis.osint",
        confidence=None,
        attributes={
            "provenance": "public reporting (reconstructed case profile, not victim-supplied data)"
        },
    ),
    # -- malware family (confirmed identity) -----------------------------------------------------
    _EntSpec(
        key="family",
        entity_type="MalwareFamily",
        value="WannaCry",
        first_seen=_at(*_D1, 8, 30),
        source_module="analysis.classifier",
        confidence=None,
        attributes={"provenance": "public (widely documented)"},
    ),
    _EntSpec(
        key="t1486",
        entity_type="MitreTechnique",
        value="T1486 Data Encrypted for Impact (file encryption + Bitcoin ransom)",
        first_seen=_at(*_D1, 9, 0),
        source_module="analysis.ioc",
        confidence=None,
        attributes={"provenance": "public (MITRE ATT&CK)"},
    ),
    # -- the three published ransom BTC wallets (reference; NO fabricated trace) ------------------
    _EntSpec(
        key="wallet1",
        entity_type="Wallet",
        value="13AM4VW2dhxYgXeQepoHkHSQuy6NgaEb94",  # pragma: allowlist secret
        first_seen=_at(*_D1, 9, 30),
        source_module="reference.blockchain",
        confidence=None,
        attributes=_ref(
            "published WannaCry ransom BTC wallet (public on-chain reporting)",
            received_reference=(
                "~51 BTC (~$130k) total across the three wallets by mid-2017 (public on-chain "
                "reporting); reference only — no QAIF-collected trace. Live BTC trace available "
                "via the crypto module (bitcoin.py / Blockstream)."
            ),
            chain="bitcoin",
        ),
    ),
    _EntSpec(
        key="wallet2",
        entity_type="Wallet",
        value="12t9YDPgwueZ9NyMgw519p7AA8isjr6SMw",  # pragma: allowlist secret
        first_seen=_at(*_D1, 9, 31),
        source_module="reference.blockchain",
        confidence=None,
        attributes=_ref(
            "published WannaCry ransom BTC wallet (public on-chain reporting)", chain="bitcoin"
        ),
    ),
    _EntSpec(
        key="wallet3",
        entity_type="Wallet",
        value="115p7UMMngoj1pMvkpHijcRdfJNXj6LrLn",  # pragma: allowlist secret
        first_seen=_at(*_D1, 9, 32),
        source_module="reference.blockchain",
        confidence=None,
        attributes=_ref(
            "published WannaCry ransom BTC wallet (public on-chain reporting)", chain="bitcoin"
        ),
    ),
    # -- adversary (PROBABILISTIC attribution, R4 — never confirmed) -----------------------------
    _EntSpec(
        key="actor",
        entity_type="ThreatActor",
        value="Lazarus Group (suspected)",
        first_seen=_at(*_D1, 10, 0),
        source_module="analysis.attribution",
        confidence=0.5,
        attributes={
            "provenance": "probabilistic attribution (public reporting; contested)",
            "note": "attribution to Lazarus is PROBABILISTIC (R4), never confirmed in-case",
        },
    ),
    # -- clock_skew pair: DIFFERENT sources, 1 s apart, within the 2 s threshold ------------------
    _EntSpec(
        key="domain",
        entity_type="Domain",
        value="iuqerfsodp9ifjaposdfjhgosurijfaewrwergwea.com",
        first_seen=_at(*_D1, 15, 3, 0),
        source_module="analysis.ioc",
        confidence=None,
        attributes=_ref("published WannaCry kill-switch domain (public reporting)"),
    ),
    _EntSpec(
        key="ip2",
        entity_type="IP",
        value="91.121.65.179",
        first_seen=_at(*_D1, 15, 3, 1),
        source_module="analysis.osint",
        confidence=0.5,
        attributes=_ref("published WannaCry-associated Tor C2 node IP (public IOC reporting)"),
    ),
    # -- precision_overlap pair: two day-precision darkweb references, alone on day 2 ------------
    _EntSpec(
        key="dw1",
        entity_type="Alias",
        value="wcry_ransom_watch",
        first_seen=_at(*_D2, 10, 0),
        source_module="ingestion.darkweb",
        confidence=0.5,
        attributes={
            "provenance": (
                "reconstructed darkweb-analysis reference (illustrative; part of the "
                "reconstruction, not a collected artifact)"
            )
        },
    ),
    _EntSpec(
        key="dw2",
        entity_type="Alias",
        value="smb_exploit_seller",
        first_seen=_at(*_D2, 14, 0),
        source_module="ingestion.darkweb",
        confidence=0.5,
        attributes={
            "provenance": (
                "reconstructed darkweb-analysis reference (illustrative; not a collected artifact)"
            )
        },
    ),
)


def _seed_entities(session: Session) -> tuple[dict[str, Entity], int]:
    """The published-reference + reconstructed entity network across both tiers (see _ENTITIES)."""
    inserted = 0
    entities: dict[str, Entity] = {}
    for spec in _ENTITIES:
        ent, created = _get_or_create_entity(
            session,
            entity_type=spec.entity_type,
            value=spec.value,
            first_seen=spec.first_seen,
            source_module=spec.source_module,
            confidence=spec.confidence,
            original_tz=spec.original_tz,
            attributes=spec.attributes,
        )
        entities[spec.key] = ent
        inserted += int(created)
    return entities, inserted


def _seed_relationships(session: Session, seeded: _Seeded) -> int:
    """Diamond + infrastructure edges — both tiers (confirmed solid + probabilistic dashed)."""
    e = seeded.entities
    ev = seeded.evidence
    inserted = 0
    # (source, target, rel_type, observed_at, source_module, evidence_key, confidence)
    specs: list[tuple[str, str, str, datetime, str, str, float | None]] = [
        # confirmed: the malware checks the kill-switch domain (documented behaviour).
        ("filehash", "domain", "CONNECTED_TO", _at(*_D1, 8, 5), "analysis.ioc", "network", None),
        # probabilistic: family label + attribution + infra control (each carries a confidence).
        (
            "filehash",
            "family",
            "CLASSIFIED_AS",
            _at(*_D1, 8, 35),
            "analysis.classifier",
            "host",
            0.95,
        ),
        ("filehash", "ip2", "CONNECTED_TO", _at(*_D1, 8, 10), "analysis.osint", "network", 0.5),
        (
            "actor",
            "family",
            "ASSOCIATED_WITH",
            _at(*_D1, 10, 5),
            "analysis.attribution",
            "ioc",
            0.5,
        ),
        ("actor", "ip1", "CONTROLS", _at(*_D1, 10, 10), "analysis.attribution", "ioc", 0.4),
    ]
    for src, tgt, rel_type, observed, source, ev_key, confidence in specs:
        inserted += int(
            _ensure_relationship(
                session,
                source_id=e[src].id,
                target_id=e[tgt].id,
                rel_type=rel_type,
                observed_at=observed,
                source_module=source,
                evidence_id=ev[ev_key].id,
                confidence=confidence,
            )
        )
    return inserted


def _seed_findings(session: Session, seeded: _Seeded) -> int:
    """Confirmed (the factual public record) vs probabilistic (attribution/inference) — R4 separate.

    Includes a confirmed PROVENANCE-NOTICE finding so the PUBLIC-DATA RECONSTRUCTION label surfaces
    in a built view (Threats/Report), alongside the genesis-custody + audit provenance.
    """
    ev = seeded.evidence
    inserted = 0
    confirmed = [
        (
            "network",
            "analysis.ioc",
            "critical",
            "EternalBlue (CVE-2017-0144) exploits MS17-010 SMBv1",
            "CVE-2017-0144 (EternalBlue) is a remote code execution flaw in Microsoft SMBv1 "
            "(MS17-010); NVD CVSS v3.0 base 8.1 (HIGH), listed in the CISA Known Exploited "
            "Vulnerabilities catalog. WannaCry used it to self-propagate over 445/tcp. "
            "Public-record fact (NVD / CISA-KEV).",
            _at(*_D1, 8, 0),
        ),
        (
            "host",
            "analysis.classifier",
            "critical",
            "WannaCry encrypts files and demands Bitcoin ransom (T1486)",
            "WannaCry encrypts user files (.WNCRY) and demands ~$300-$600 in Bitcoin to three "
            "hardcoded wallet addresses (MITRE ATT&CK T1486, Data Encrypted for Impact). "
            "Public-record fact.",
            _at(*_D1, 9, 0),
        ),
        (
            "network",
            "analysis.ioc",
            "high",
            "Kill-switch domain registration halts encryption propagation",
            "The malware queries the unregistered domain "
            "iuqerfsodp9ifjaposdfjhgosurijfaewrwergwea.com before encrypting; registering it "
            "(a sinkhole) acted as a kill switch and slowed the outbreak on 12 May 2017 "
            "(~15:03-15:07 UTC). Public-record fact.",
            _at(*_D1, 15, 5),
        ),
        (
            "ioc",
            _SEED_ACTOR,
            "info",
            f"Case provenance notice: {_PROVENANCE_LABEL}",
            _PROVENANCE_NOTE,
            _at(*_D1, 8, 1),
        ),
    ]
    for ev_key, module_id, severity, title, description, observed in confirmed:
        inserted += int(
            _ensure_finding(
                session,
                evidence_id=ev[ev_key].id,
                module_id=module_id,
                severity=severity,
                title=title,
                description=description,
                observed_at=observed,
            )
        )
    probabilistic = [
        (
            "ioc",
            "analysis.attribution",
            "high",
            "Probable attribution to Lazarus Group",
            "Shared code and infrastructure overlap were publicly reported (Google, Symantec, "
            "Kaspersky) linking WannaCry to the Lazarus Group.",
            _at(*_D1, 10, 20),
            0.5,
            "code + infrastructure overlap (public reporting)",
            "attribution is probabilistic and contested; overlap is not proof and it is never "
            "confirmed in-case (R4)",
        ),
        (
            "network",
            "analysis.ioc",
            "medium",
            "Kill-switch design suggests an unfinished/testing build",
            "Some analysts inferred the domain-check kill switch pointed to an unfinished or "
            "test build rather than a deliberate control.",
            _at(*_D1, 15, 30),
            0.4,
            "behavioural inference from the kill-switch design",
            "speculative; alternative explanations (sandbox-evasion) exist and are unresolved",
        ),
        (
            "ioc",
            "reference.blockchain",
            "medium",
            "Ransom receipts small relative to infection scale",
            "Public on-chain analysis of the three ransom wallets showed total receipts far below "
            "what the infection scale might imply.",
            _at(*_D1, 11, 0),
            0.6,
            "on-chain reference (public blockchain reporting)",
            "reference only — no QAIF-collected BTC trace; a live trace is available via the "
            "crypto module (bitcoin.py / Blockstream)",
        ),
    ]
    for (
        ev_key,
        module_id,
        severity,
        title,
        description,
        observed,
        confidence,
        method,
        limitations,
    ) in probabilistic:
        inserted += int(
            _ensure_probabilistic_finding(
                session,
                evidence_id=ev[ev_key].id,
                module_id=module_id,
                severity=severity,
                title=title,
                description=description,
                observed_at=observed,
                confidence=confidence,
                method_description=method,
                limitations=limitations,
            )
        )
    return inserted


def _seed_suggestions(session: Session, seeded: _Seeded) -> int:
    """One PENDING AI suggestion so the R6 review queue has a live item (backend; excluded from the
    official report)."""
    ev = seeded.evidence
    return int(
        _ensure_suggestion(
            session,
            prompt_hash="wannacry-recon-suggestion-1",
            output_text=(
                "Consider requesting exchange KYC for deposits into the three published ransom "
                "wallets — a live BTC trace via the crypto module can establish cash-out paths."
            ),
            reasoning=(
                "The three ransom wallets are public; an on-chain trace + exchange KYC could "
                "surface cash-out endpoints. AI-generated suggestion, awaiting human review (R6)."
            ),
            cited_evidence_ids=[ev["ioc"].id],
            created_at=_at(*_D1, 11, 30),
        )
    )


def seed_wannacry(session: Session) -> int:
    """Idempotently build the reconstructed WannaCry case (INSERT-only). Returns rows inserted.

    Get-or-create throughout: a fresh DB gets the full case; a DB holding an earlier version gets
    only the missing rows appended (R3-safe). The caller owns the commit.
    """
    created_case = _ensure_case(session)
    evidence, ev_inserted = _seed_evidence(session)
    entities, ent_inserted = _seed_entities(session)
    seeded = _Seeded(evidence=evidence, entities=entities, inserted=0)
    rel_inserted = _seed_relationships(session, seeded)
    find_inserted = _seed_findings(session, seeded)
    sugg_inserted = _seed_suggestions(session, seeded)

    inserted = (
        int(created_case)
        + ev_inserted
        + ent_inserted
        + rel_inserted
        + find_inserted
        + sugg_inserted
    )

    # R10: record the seed/enrich as a state-changing action — but only when something was actually
    # inserted, so a no-op re-run does not grow the (append-only) audit log.
    if inserted:
        record_audit(
            session,
            actor=_SEED_ACTOR,
            action="case.seed",
            target=f"case:{WANNACRY_CASE_ID}",
            case_id=WANNACRY_CASE_ID,
            occurred_at=datetime.now(UTC),
            details=(
                f"{_PROVENANCE_LABEL} — WannaCry public-data reconstruction seeded/enriched "
                f"({inserted} row(s)) via scripts.seed_wannacry"
            ),
        )
    session.flush()
    return inserted


def reconcile_timeline(session: Session) -> TimelineResult:
    """Run the REAL timeline module over the seeded rows (read-only) to confirm the ambiguities."""
    config = TimelineConfig()
    source = PostgresTimelineSource(session, config)
    return CorrelationTimelineModule(source, config).reconcile_case(WANNACRY_CASE_ID)


def project_graph() -> tuple[int, int]:
    """Project the case graph into Neo4j via the real 4.1 projection; return ``(nodes, edges)``."""
    from modules.correlation.graph import (
        CorrelationGraphModule,
        Neo4jConfig,
        PostgresGraphSource,
    )
    from modules.correlation.graph.neo4j_backend import Neo4jGraphBackend

    neo4j_config = Neo4jConfig.from_env()
    backend = Neo4jGraphBackend(neo4j_config)
    engine = _engine_from_url(_database_url())
    try:
        with session_factory(engine)() as session:
            module = CorrelationGraphModule(PostgresGraphSource(session), backend, neo4j_config)
            report = module.rebuild_case(WANNACRY_CASE_ID)
        return len(report.plan.nodes), len(report.plan.edges)
    finally:
        backend.close()
        engine.dispose()


# ---------------------------------------------------------------------------
# Summary
# ---------------------------------------------------------------------------


@dataclass
class _Counts:
    """Per-tier / per-table counts read back from Postgres for the operator summary."""

    entities_confirmed: int
    entities_probabilistic: int
    relationships_confirmed: int
    relationships_probabilistic: int
    findings_confirmed: int
    findings_probabilistic: int
    evidence: int
    suggestions_total: int
    suggestions_pending: int


def _read_counts(session: Session) -> _Counts:
    """Read the reconstructed case's per-tier / per-table counts (tier = confidence-is-NULL, R4)."""

    def _count(model: type[Any], *conds: Any) -> int:  # noqa: ANN401 — generic SQLAlchemy count
        return int(
            session.scalar(
                select(func.count())
                .select_from(model)
                .where(model.case_id == WANNACRY_CASE_ID, *conds)
            )
            or 0
        )

    return _Counts(
        entities_confirmed=_count(Entity, Entity.confidence.is_(None)),
        entities_probabilistic=_count(Entity, Entity.confidence.is_not(None)),
        relationships_confirmed=_count(Relationship, Relationship.confidence.is_(None)),
        relationships_probabilistic=_count(Relationship, Relationship.confidence.is_not(None)),
        findings_confirmed=_count(Finding),
        findings_probabilistic=_count(ProbabilisticFinding),
        evidence=_count(Evidence),
        suggestions_total=_count(AiSuggestion),
        suggestions_pending=_count(AiSuggestion, AiSuggestion.status == "pending"),
    )


def _print_summary(
    *,
    inserted: int,
    counts: _Counts,
    timeline: TimelineResult,
    graph_nodes: int | None,
    graph_edges: int | None,
    graph_error: str | None,
) -> None:
    """Print the case id + a one-block, human-readable summary of the reconstructed case."""
    ambiguities = timeline.probabilistic_findings
    kind_counts = {
        "assumed_tz": sum(1 for f in ambiguities if f.kind == AMBIGUITY_ASSUMED_TZ),
        "tie": sum(1 for f in ambiguities if f.kind == AMBIGUITY_TIE),
        "clock_skew": sum(1 for f in ambiguities if f.kind == AMBIGUITY_CLOCK_SKEW),
        "precision_overlap": sum(1 for f in ambiguities if f.kind == AMBIGUITY_PRECISION_OVERLAP),
    }
    all_four = all(v > 0 for v in kind_counts.values())
    ambiguity_line = ", ".join(f"{k}×{v}" for k, v in kind_counts.items())

    if inserted == 0:
        action = "ALREADY COMPLETE — every row already present (idempotent no-op)"
    else:
        action = f"SEEDED/ENRICHED — {inserted} row(s) inserted this run (INSERT-only, R3-safe)"

    if graph_error is not None:
        graph_line = f"NOT projected — {graph_error}"
    else:
        graph_line = f"projected to Neo4j — {graph_nodes} node(s), {graph_edges} edge(s), tiered"

    lines = [
        "",
        "=" * 74,
        f"QAIF WannaCry reconstruction case {action}",
        "-" * 74,
        f"  case_id      : {WANNACRY_CASE_ID}",
        f"  case_number  : {WANNACRY_CASE_NUMBER}",
        f"  title        : {WANNACRY_CASE_TITLE}",
        f"  provenance   : {_PROVENANCE_LABEL} (genesis custody + provenance finding + audit)",
        "-" * 74,
        f"  entities     : {counts.entities_confirmed} confirmed + "
        f"{counts.entities_probabilistic} probabilistic (both tiers, R4)",
        f"  relationships: {counts.relationships_confirmed} confirmed + "
        f"{counts.relationships_probabilistic} probabilistic (solid + dashed edges)",
        f"  findings     : {counts.findings_confirmed} confirmed + "
        f"{counts.findings_probabilistic} probabilistic (separate tables, R4)",
        f"  evidence     : {counts.evidence} benign stand-in(s) — real SHA-256 (R2) + custody (R3)",
        f"  timeline     : {len(timeline.events)} event(s), {len(ambiguities)} ambiguity find(s)",
        f"                 kinds: {ambiguity_line}  "
        f"[{'ALL FOUR PRESENT' if all_four else 'INCOMPLETE'}]",
        f"  suggestions  : {counts.suggestions_total} total, {counts.suggestions_pending} pending "
        "(R6 review queue)",
        f"  graph        : {graph_line}",
        "-" * 74,
        "  crypto view  : intentionally EMPTY — wallets seeded as references (no fabricated hops); "
        "a live BTC trace via the crypto module would populate it",
        "  CVE view     : /cves is a case-INDEPENDENT Stage-C lookup; CVE-2017-0144 is represented "
        "in Findings + as a MitreTechnique entity",
        f"  Load in the frontend / API:  case {WANNACRY_CASE_ID}",
        "=" * 74,
        "",
    ]
    print("\n".join(lines))  # noqa: T201 — this IS the operator-facing output


def main() -> int:
    """Seed (idempotently) the WannaCry case, project its graph, print the summary."""
    load_env()  # so `python -m scripts.seed_wannacry` picks up the local .env (dev, R7)
    engine = _engine_from_url(_database_url())
    graph_error: str | None = None
    graph_nodes: int | None = None
    graph_edges: int | None = None
    try:
        with session_factory(engine)() as session:
            inserted = seed_wannacry(session)
            session.commit()
            timeline = reconcile_timeline(session)
            counts = _read_counts(session)
    finally:
        engine.dispose()

    # Neo4j mirror is derived from Postgres — project it in its own session. A projection failure is
    # surfaced (never swallowed), but is not fatal: `/graph` reads from Postgres regardless.
    try:
        graph_nodes, graph_edges = project_graph()
    except Exception as exc:  # noqa: BLE001 — surfaced below, not silently swallowed
        graph_error = f"{type(exc).__name__}: {exc}"

    _print_summary(
        inserted=inserted,
        counts=counts,
        timeline=timeline,
        graph_nodes=graph_nodes,
        graph_edges=graph_edges,
        graph_error=graph_error,
    )
    # Exit non-zero ONLY if the graph projection was requested but failed, so the operator notices.
    return 1 if graph_error is not None else 0


if __name__ == "__main__":
    sys.exit(main())
