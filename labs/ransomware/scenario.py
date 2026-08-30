"""Seed the BEC-to-ransomware kill-chain training lab into a dedicated case (Prompt 6.4).

Purpose
-------
The redistributable teaching artifact: ONE coherent, staged incident — a business-email-compromise
phish that escalates through cloud-identity theft, lateral movement, ransomware encryption, a ransom
demand, and a leak-site extortion listing — seeded into a DEDICATED lab case (``700010``) so a
cohort can walk the whole kill chain in the console as REAL platform data from the real write paths.

This is the CLAUDE.md §1 exception, and the ONLY one: the victim ("Contoso Labs Ltd") and every
identifier here are INVENTED, because the lab is distributed beyond the investigator's own legal
authorization (future cohorts receive it) and so must contain no real victim's data. It is a
distribution constraint on a teaching artifact — never a licence to prefer synthetic data anywhere
else. Every hash, address, and onion here is deterministically derived from a synthetic label
(:func:`_synthetic_sha256` / :func:`_synthetic_onion`), never copied from a real sample.

Modelled on ``scripts.seed_case``
---------------------------------
Same proven machinery and discipline: **get-or-create per row** (query by natural key, INSERT only
when absent), so a re-run never duplicates a row and NEVER re-appends custody — R3 is append-only at
the database level, and a second ACQUIRED would be rejected anyway. Offline (no network), env-only
config (R7). The kill chain is declared as data (the ``_*_SPECS`` below) and built through the
helpers, so the narrative is legible and a test/solution-key can assert the expected shape.

R-rules honoured (mirrors ``scripts.seed_case``)
------------------------------------------------
* **R2** — every evidence item carries a real SHA-256 (a genuine digest of a synthetic label).
* **R3** — evidence custody is an append-only ACQUIRED→ANALYZED chain, written ONLY on creation.
* **R4** — confirmed and probabilistic output are physically separated: DIRECT artifacts (the email,
  the sign-in, the encryptor process, the wallet) are confirmed (``confidence is None``); every
  ATTRIBUTION / family / actor / campaign judgement is probabilistic (carries a ``confidence`` and,
  for findings, ``method_description`` + ``limitations`` in the separate table). Attribution is
  NEVER confirmed.
* **R7** — the database URL comes only from the environment; no secret in code.
* **R8** — every timestamp is UTC with its original zone recorded; the stages are chronologically
  ordered (phish → compromise → movement → encryption → ransom → leak) so the timeline reconciles.
* **R10** — the seed writes one audit entry, only when something was actually inserted.

Configuration (R7 — env only)
------------------------------
* ``DATABASE_URL`` (preferred) or ``APP_DATABASE_URL`` — Postgres.
* ``NEO4J_URI`` / ``NEO4J_USER`` / ``NEO4J_PASSWORD`` — the optional graph mirror; a projection
  failure is surfaced (never swallowed) but is not fatal (``/graph`` reads from Postgres anyway).

Run it: ``python -m labs.ransomware.scenario`` (idempotent, INSERT-only, offline).
"""

from __future__ import annotations

import base64
import hashlib
import os
import sys
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from core.audit.log import record_audit
from core.cases.models import Case
from core.contracts.entity import EntityType, normalize_value
from core.contracts.relationship import RelationshipType
from core.db.models import (
    Entity,
    Evidence,
    Finding,
    ProbabilisticFinding,
    Relationship,
)
from core.db.session import engine_from_url as _engine_from_url
from core.db.session import session_factory
from core.evidence.custody import append_custody_entry, verify_chain
from core.evidence.models import CustodyAction
from modules.correlation.timeline import (
    CorrelationTimelineModule,
    PostgresTimelineSource,
    TimelineConfig,
    TimelineResult,
)
from scripts._env import load_env

# ---------------------------------------------------------------------------
# The dedicated lab case — DISTINCT from the demo case (700001). The lab is its own self-contained
# scenario, so the frontend/lab guide can hardcode this id.
# ---------------------------------------------------------------------------
LAB_RANSOMWARE_CASE_ID = 700010
LAB_RANSOMWARE_CASE_NUMBER = "QAIF-LAB-RANSOMWARE-2026-001"
LAB_RANSOMWARE_CASE_TITLE = "Lab — BEC-to-ransomware kill chain (synthetic training scenario)"

# The actor recorded on the R10 audit row and as custody/entity provenance.
_SEED_ACTOR = "labs.ransomware.scenario"
_ANALYST_ACTOR = "lab.analyst"

# R8: a source that recorded a zone stores it; all synthetic lab events are authored in UTC.
_TZ_UTC = "UTC"

# Incident days (UTC; R8). Ordered so the timeline runs phish → compromise → movement → encryption →
# ransom → leak, spaced over realistic intervals.
_D1: tuple[int, int, int] = (2026, 3, 2)  # 1. initial access (phishing)
_D2: tuple[int, int, int] = (2026, 3, 3)  # 2. cloud identity compromise
_D3: tuple[int, int, int] = (2026, 3, 4)  # 3. lateral movement
_D4: tuple[int, int, int] = (2026, 3, 5)  # 4-5. encryption + ransom note
_D5: tuple[int, int, int] = (2026, 3, 9)  # 6. leak-site listing

# The synthetic-derivation namespace. Every fabricated digest/address/onion is a REAL hash of a
# label in this namespace — deterministic, offline, and provably not a copied real sample.
_SYNTHETIC_NS = "qaif-lab-ransomware-2026::"


def _at(year: int, month: int, day: int, hour: int, minute: int, second: int = 0) -> datetime:
    """A tz-aware UTC instant (R8: everything is stored/compared in UTC)."""
    return datetime(year, month, day, hour, minute, second, tzinfo=UTC)


def _synthetic_sha256(label: str) -> str:
    """A REAL SHA-256 (lowercase hex) of a namespaced synthetic *label*.

    Deterministic and offline: the digest is genuine (so R2's "every evidence item has a real
    SHA-256" holds) while the pre-image is a lab label, never a real file — the honest way to have a
    realistic hash that is provably synthetic.
    """
    return hashlib.sha256(f"{_SYNTHETIC_NS}{label}".encode()).hexdigest()


def _synthetic_onion(label: str) -> str:
    """A v3-shaped ``.onion`` (56 base32 chars) derived from a synthetic *label*.

    A real Tor v3 address is 56 base32 characters (the base32 of a 32-byte key); base32 of a SHA-256
    digest is exactly 56 chars, so this has the right shape while being deterministic and synthetic.
    """
    digest = hashlib.sha256(f"{_SYNTHETIC_NS}{label}".encode()).digest()
    return base64.b32encode(digest).decode("ascii").lower() + ".onion"


# Fabricated identifiers, derived once. Note the DELIBERATE identity overlaps that make the graph
# cohere: the encryptor sample's evidence SHA-256 IS the FileHash entity's value, and the leak-site
# capture's evidence SHA-256 IS the WebResource's content-identity value.
_HASH_DROPPER = _synthetic_sha256("dropped-tool/svc-host.exe")
_HASH_ENCRYPTOR = _synthetic_sha256("encryptor/lockbitlab.exe")
_LEAK_CONTENT_SHA = _synthetic_sha256("leaksite/contoso-labs-listing.html")
_ONION_V3 = _synthetic_onion("leak-site")
# A synthetic EVM ransom address (0x + 40 hex); the entity layer re-checksums it to EIP-55.
_RANSOM_WALLET = "0x" + _synthetic_sha256("ransom-wallet")[:40]
# A synthetic on-chain payment tx hash (0x + 64 hex).
_RANSOM_TX = "0x" + _synthetic_sha256("ransom-tx")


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
# The kill chain, declared as DATA (specs) so it reads as a narrative and a test can assert it.
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class _EvidenceSpec:
    """One evidence item: a real SHA-256 (R2) + an ACQUIRED→ANALYZED custody chain (R3)."""

    key: str
    filename: str
    evidence_type: str
    sha256: str
    size_bytes: int
    acquired_at: datetime
    source_description: str


@dataclass(frozen=True)
class _EntitySpec:
    """One kill-chain node. ``confidence is None`` ⇒ CONFIRMED; a float ⇒ PROBABILISTIC (R4)."""

    key: str
    entity_type: EntityType
    value: str
    first_seen: datetime
    source_module: str
    confidence: float | None
    stage: int
    attributes: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class _RelSpec:
    """One typed edge. ``confidence is None`` ⇒ CONFIRMED; a float ⇒ PROBABILISTIC (R4)."""

    source_key: str
    target_key: str
    rel_type: RelationshipType
    observed_at: datetime
    source_module: str
    evidence_key: str
    confidence: float | None
    stage: int


@dataclass(frozen=True)
class _FindingSpec:
    """A CONFIRMED finding (R4: never carries a confidence)."""

    evidence_key: str
    module_id: str
    severity: str
    title: str
    description: str
    observed_at: datetime


@dataclass(frozen=True)
class _ProbFindingSpec:
    """A PROBABILISTIC finding (separate table, R4): confidence + method + limitations, required."""

    evidence_key: str
    module_id: str
    severity: str
    title: str
    description: str
    observed_at: datetime
    confidence: float
    method_description: str
    limitations: str


# The six-stage kill chain, one human-readable line per stage (the solution key / lab guide narrates
# from this).
KILL_CHAIN_STAGES: tuple[str, ...] = (
    "1. Initial access (phishing): a BEC invoice-lure EmailMessage SENT_FROM the attacker "
    "EmailAddress, carrying a malicious URL whose Domain RESOLVED_TO a C2 IP.",
    "2. Cloud identity compromise: the victim Account AUTHENTICATED_AS the victim Identity, its "
    "anomalous sign-in CONNECTED_TO the attacker IP, yielding a stolen SessionToken and AccessKey.",
    "3. Lateral movement: a tool Process EXECUTED_ON the victim Device (which the compromised "
    "Account CONTROLS), dropping a tool FileHash.",
    "4. Encryption: a ransomware Process CLASSIFIED_AS a MalwareFamily (probabilistic) and "
    "ASSOCIATED_WITH MITRE T1486, deploying the encryptor FileHash.",
    "5. Ransom + wallet: the note names a Wallet the ThreatActor CONTROLS (probabilistic), FUNDED "
    "by a ransom-payment Transaction.",
    "6. Leak-site extortion: a WebResource listing on an OnionAddress CLAIMS a VictimOrg, tied to "
    "a Campaign and a LeakedCredential, ATTRIBUTED_TO the ThreatActor (probabilistic — never "
    "confirmed).",
)

# -- Evidence: one item per stage, each SHA-256'd (R2) with append-only custody (R3). --------------
_EVIDENCE_SPECS: tuple[_EvidenceSpec, ...] = (
    _EvidenceSpec(
        "phish_eml",
        "phish-invoice.eml",
        "email",
        _synthetic_sha256("evidence/phish-invoice.eml"),
        48_210,
        _at(*_D1, 7, 50),
        "M365 quarantine export (SYNTHETIC lab evidence)",
    ),
    _EvidenceSpec(
        "signin_log",
        "entra-signin.json",
        "log",
        _synthetic_sha256("evidence/entra-signin.json"),
        12_880,
        _at(*_D2, 9, 20),
        "Entra ID sign-in logs (SYNTHETIC lab evidence)",
    ),
    _EvidenceSpec(
        "edr_telemetry",
        "edr-process-tree.json",
        "telemetry",
        _synthetic_sha256("evidence/edr-process-tree.json"),
        73_400,
        _at(*_D3, 10, 50),
        "EDR process telemetry (SYNTHETIC lab evidence)",
    ),
    _EvidenceSpec(
        "encryptor_sample",
        "encryptor.bin",
        "sample",
        # Identity overlap: this evidence IS the encryptor, so its digest == the FileHash entity.
        _HASH_ENCRYPTOR,
        189_952,
        _at(*_D4, 1, 50),
        "host-quarantined dropper — SYNTHETIC, NOT a real malware sample",
    ),
    _EvidenceSpec(
        "ransom_note",
        "RESTORE-FILES.txt",
        "note",
        _synthetic_sha256("evidence/RESTORE-FILES.txt"),
        4_096,
        _at(*_D4, 3, 0),
        "encryptor drop directory (SYNTHETIC lab evidence)",
    ),
    _EvidenceSpec(
        "leaksite_capture",
        "leaksite-listing.html",
        "web_capture",
        # Identity overlap: a WebResource's identity is its content hash — this capture's digest.
        _LEAK_CONTENT_SHA,
        26_517,
        _at(*_D5, 7, 20),
        "Tor leak-site capture (SYNTHETIC lab evidence)",
    ),
)

# -- Entities: the kill-chain nodes, in chronological first_seen order (so the timeline is ordered).
_ENTITY_SPECS: tuple[_EntitySpec, ...] = (
    # Stage 1 — initial access (phishing). Direct artifacts are confirmed; maliciousness is carried
    # by the probabilistic actor/family/attribution below and the probabilistic findings.
    _EntitySpec(
        "phish_msg",
        EntityType.EMAIL_MESSAGE,
        "20260302T0805Z-9f3c@evil-phish.example",
        _at(*_D1, 8, 5),
        "ingestion.email",
        None,
        1,
        {"subject": "Overdue invoice 8842 — action required", "role": "phishing-lure"},
    ),
    _EntitySpec(
        "sender_addr",
        EntityType.EMAIL_ADDRESS,
        "accounts-payable@evil-phish.example",
        _at(*_D1, 8, 5),
        "ingestion.email",
        None,
        1,
        {"role": "attacker-sender", "display_name": "Accounts Payable"},
    ),
    _EntitySpec(
        "phish_url",
        EntityType.URL,
        "http://evil-phish.example/invoice/view?id=8842",
        _at(*_D1, 8, 6),
        "analysis.ioc",
        None,
        1,
        {"role": "credential-harvest-link"},
    ),
    _EntitySpec(
        "phish_domain",
        EntityType.DOMAIN,
        "evil-phish.example",
        _at(*_D1, 8, 7),
        "analysis.ioc",
        None,
        1,
        {"role": "attacker-infrastructure"},
    ),
    _EntitySpec(
        "c2_ip",
        EntityType.IP,
        "203.0.113.66",
        _at(*_D1, 8, 9),
        "analysis.ioc",
        None,
        1,
        {"role": "c2", "asn": "AS64500 (synthetic)"},
    ),
    # Stage 2 — cloud identity compromise (Entra/M365-style).
    _EntitySpec(
        "victim_identity",
        EntityType.IDENTITY,
        "j.okafor@contoso-labs.example",
        _at(*_D2, 9, 30),
        "ingestion.cloud",
        None,
        2,
        {"role": "victim-user", "department": "Finance"},
    ),
    _EntitySpec(
        "victim_account",
        EntityType.ACCOUNT,
        "AAD:6f2c1a90-lab-okafor",
        _at(*_D2, 9, 31),
        "ingestion.cloud",
        None,
        2,
        {"role": "compromised-account", "tenant": "contoso-labs (synthetic)"},
    ),
    _EntitySpec(
        "attacker_ip",
        EntityType.IP,
        "198.51.100.23",
        _at(*_D2, 9, 32),
        "ingestion.cloud",
        None,
        2,
        {"role": "anomalous-signin-source", "geo": "unexpected (synthetic)"},
    ),
    _EntitySpec(
        "stolen_session",
        EntityType.SESSION_TOKEN,
        "ESTSAUTH:lab-8f21c4d0e5",
        _at(*_D2, 9, 33),
        "ingestion.cloud",
        None,
        2,
        {"role": "stolen-token", "method": "token-replay (synthetic)"},
    ),
    _EntitySpec(
        "persistence_key",
        EntityType.ACCESS_KEY,
        "AKIA-LAB-EXAMPLE-7F3Q2",
        _at(*_D2, 9, 40),
        "ingestion.cloud",
        None,
        2,
        {"role": "attacker-persistence"},
    ),
    # Stage 3 — lateral movement.
    _EntitySpec(
        "host_device",
        EntityType.DEVICE,
        "FIN-WS-014.contoso-labs.example",
        _at(*_D3, 11, 0),
        "ingestion.edr",
        None,
        3,
        {"role": "compromised-endpoint", "os": "Windows 11 (synthetic)"},
    ),
    _EntitySpec(
        "tool_process",
        EntityType.PROCESS,
        r"C:\Users\Public\svc-host.exe (pid 4820)",
        _at(*_D3, 11, 5),
        "ingestion.edr",
        None,
        3,
        {"role": "post-exploitation-tool"},
    ),
    _EntitySpec(
        "tool_hash",
        EntityType.FILE_HASH,
        _HASH_DROPPER,
        _at(*_D3, 11, 6),
        "analysis.sandbox",
        None,
        3,
        {"role": "dropped-tool", "algo": "sha256"},
    ),
    # Stage 4 — encryption (the ransomware).
    _EntitySpec(
        "ransom_process",
        EntityType.PROCESS,
        r"C:\Windows\Temp\lockbitlab.exe (pid 6120)",
        _at(*_D4, 2, 15),
        "ingestion.edr",
        None,
        4,
        {"role": "encryptor"},
    ),
    _EntitySpec(
        "encryptor_hash",
        EntityType.FILE_HASH,
        _HASH_ENCRYPTOR,
        _at(*_D4, 2, 16),
        "analysis.sandbox",
        None,
        4,
        {"role": "encryptor-binary", "algo": "sha256"},
    ),
    _EntitySpec(
        "ransom_family",
        EntityType.MALWARE_FAMILY,
        "LockBit (suspected)",
        _at(*_D4, 2, 20),
        "analysis.classifier",
        0.7,
        4,
        {"aka": ["LockBit", "LockBit 3.0"], "note": "synthetic lab label"},
    ),
    _EntitySpec(
        "mitre_t1486",
        EntityType.MITRE_TECHNIQUE,
        "T1486",
        _at(*_D4, 2, 21),
        "analysis.classifier",
        None,
        4,
        {"name": "Data Encrypted for Impact", "tactic": "Impact", "framework": "MITRE ATT&CK"},
    ),
    # Stage 5 — ransom note + wallet. The actor is introduced here (the note is signed by the group)
    # and reused in stage 6; attribution stays PROBABILISTIC throughout (R4).
    _EntitySpec(
        "threat_actor",
        EntityType.THREAT_ACTOR,
        "LockBit affiliate (suspected)",
        _at(*_D4, 3, 5),
        "analysis.attribution",
        0.5,
        5,
        {"role": "adversary", "basis": "leak-site + tooling overlap"},
    ),
    _EntitySpec(
        "ransom_wallet",
        EntityType.WALLET,
        _RANSOM_WALLET,
        _at(*_D4, 3, 10),
        "analysis.crypto",
        None,
        5,
        {"role": "ransom-address", "chain": "evm (synthetic)"},
    ),
    _EntitySpec(
        "ransom_tx",
        EntityType.TRANSACTION,
        _RANSOM_TX,
        _at(*_D4, 20, 0),
        "analysis.crypto",
        None,
        5,
        {"role": "ransom-payment", "chain": "evm (synthetic)"},
    ),
    # Stage 6 — leak-site extortion listing.
    _EntitySpec(
        "onion_addr",
        EntityType.ONION_ADDRESS,
        _ONION_V3,
        _at(*_D5, 7, 30),
        "ingestion.darkweb",
        None,
        6,
        {"role": "leak-site", "tor": "v3"},
    ),
    _EntitySpec(
        "leak_listing",
        EntityType.WEB_RESOURCE,
        _LEAK_CONTENT_SHA,
        _at(*_D5, 7, 31),
        "ingestion.darkweb",
        None,
        6,
        {"role": "leak-listing", "source_url": f"http://{_ONION_V3}/leaks/contoso-labs"},
    ),
    _EntitySpec(
        "victim_org",
        EntityType.VICTIM_ORG,
        "Contoso Labs Ltd",
        _at(*_D5, 7, 32),
        "analysis.osint",
        None,
        6,
        {"role": "victim", "sector": "biotech (synthetic)"},
    ),
    _EntitySpec(
        "campaign",
        EntityType.CAMPAIGN,
        "Operation Ledger Freeze (lab)",
        _at(*_D5, 7, 33),
        "analysis.attribution",
        0.55,
        6,
        {"note": "synthetic lab campaign label"},
    ),
    _EntitySpec(
        "leaked_cred",
        EntityType.LEAKED_CREDENTIAL,
        "j.okafor@contoso-labs.example",
        _at(*_D5, 7, 34),
        "ingestion.darkweb",
        None,
        6,
        {"role": "leaked-credential", "source": "leak-site dump"},
    ),
    _EntitySpec(
        "actor_alias",
        EntityType.ALIAS,
        "L0ckB1tSupp (lab)",
        _at(*_D5, 7, 35),
        "ingestion.darkweb",
        0.5,
        6,
        {"role": "actor-handle"},
    ),
)

# -- Relationships: the typed edges, both tiers. Confirmed edges carry no confidence; every
#    attribution / family / actor / campaign edge is probabilistic (R4). --------------------------
_RELATIONSHIP_SPECS: tuple[_RelSpec, ...] = (
    # Stage 1 — phishing (all confirmed direct artifacts).
    _RelSpec(
        "phish_msg",
        "sender_addr",
        RelationshipType.SENT_FROM,
        _at(*_D1, 8, 5),
        "ingestion.email",
        "phish_eml",
        None,
        1,
    ),
    _RelSpec(
        "phish_msg",
        "phish_url",
        RelationshipType.CONNECTED_TO,
        _at(*_D1, 8, 6),
        "ingestion.email",
        "phish_eml",
        None,
        1,
    ),
    _RelSpec(
        "phish_url",
        "phish_domain",
        RelationshipType.CONNECTED_TO,
        _at(*_D1, 8, 7),
        "analysis.ioc",
        "phish_eml",
        None,
        1,
    ),
    _RelSpec(
        "phish_domain",
        "c2_ip",
        RelationshipType.RESOLVED_TO,
        _at(*_D1, 8, 9),
        "analysis.ioc",
        "phish_eml",
        None,
        1,
    ),
    # Stage 2 — cloud identity compromise (confirmed sign-in facts).
    _RelSpec(
        "victim_account",
        "victim_identity",
        RelationshipType.AUTHENTICATED_AS,
        _at(*_D2, 9, 31),
        "ingestion.cloud",
        "signin_log",
        None,
        2,
    ),
    _RelSpec(
        "victim_account",
        "attacker_ip",
        RelationshipType.CONNECTED_TO,
        _at(*_D2, 9, 32),
        "ingestion.cloud",
        "signin_log",
        None,
        2,
    ),
    _RelSpec(
        "victim_account",
        "stolen_session",
        RelationshipType.CONNECTED_TO,
        _at(*_D2, 9, 33),
        "ingestion.cloud",
        "signin_log",
        None,
        2,
    ),
    _RelSpec(
        "victim_account",
        "persistence_key",
        RelationshipType.CONNECTED_TO,
        _at(*_D2, 9, 40),
        "ingestion.cloud",
        "signin_log",
        None,
        2,
    ),
    # Stage 3 — lateral movement (confirmed execution + observed account control).
    _RelSpec(
        "tool_process",
        "host_device",
        RelationshipType.EXECUTED_ON,
        _at(*_D3, 11, 5),
        "ingestion.edr",
        "edr_telemetry",
        None,
        3,
    ),
    _RelSpec(
        "victim_account",
        "host_device",
        RelationshipType.CONTROLS,
        _at(*_D3, 11, 5),
        "ingestion.edr",
        "edr_telemetry",
        None,
        3,
    ),
    _RelSpec(
        "tool_process",
        "tool_hash",
        RelationshipType.CONNECTED_TO,
        _at(*_D3, 11, 6),
        "analysis.sandbox",
        "edr_telemetry",
        None,
        3,
    ),
    # Stage 4 — encryption. CLASSIFIED_AS / ASSOCIATED_WITH are ALWAYS probabilistic (R4); the
    # execution/deployment facts are confirmed.
    _RelSpec(
        "ransom_process",
        "encryptor_hash",
        RelationshipType.CONNECTED_TO,
        _at(*_D4, 2, 16),
        "ingestion.edr",
        "encryptor_sample",
        None,
        4,
    ),
    _RelSpec(
        "tool_process",
        "encryptor_hash",
        RelationshipType.DEPLOYED,
        _at(*_D4, 2, 15),
        "ingestion.edr",
        "encryptor_sample",
        None,
        4,
    ),
    _RelSpec(
        "ransom_process",
        "ransom_family",
        RelationshipType.CLASSIFIED_AS,
        _at(*_D4, 2, 20),
        "analysis.classifier",
        "encryptor_sample",
        0.7,
        4,
    ),
    _RelSpec(
        "ransom_process",
        "mitre_t1486",
        RelationshipType.ASSOCIATED_WITH,
        _at(*_D4, 2, 21),
        "analysis.classifier",
        "encryptor_sample",
        0.8,
        4,
    ),
    # Stage 5 — ransom + wallet. Actor control is attribution (probabilistic); the payment is
    # a confirmed on-chain fact.
    _RelSpec(
        "threat_actor",
        "ransom_wallet",
        RelationshipType.CONTROLS,
        _at(*_D4, 3, 10),
        "analysis.attribution",
        "ransom_note",
        0.5,
        5,
    ),
    _RelSpec(
        "ransom_tx",
        "ransom_wallet",
        RelationshipType.FUNDED,
        _at(*_D4, 20, 0),
        "analysis.crypto",
        "ransom_note",
        None,
        5,
    ),
    # Stage 6 — leak-site extortion. Every attribution edge stays probabilistic; the listing's
    # hosting is a confirmed fact.
    _RelSpec(
        "leak_listing",
        "onion_addr",
        RelationshipType.CONNECTED_TO,
        _at(*_D5, 7, 31),
        "ingestion.darkweb",
        "leaksite_capture",
        None,
        6,
    ),
    _RelSpec(
        "threat_actor",
        "victim_org",
        RelationshipType.CLAIMED,
        _at(*_D5, 7, 32),
        "analysis.attribution",
        "leaksite_capture",
        0.5,
        6,
    ),
    _RelSpec(
        "campaign",
        "threat_actor",
        RelationshipType.ATTRIBUTED_TO,
        _at(*_D5, 7, 33),
        "analysis.attribution",
        "leaksite_capture",
        0.5,
        6,
    ),
    _RelSpec(
        "onion_addr",
        "threat_actor",
        RelationshipType.ASSOCIATED_WITH,
        _at(*_D5, 7, 34),
        "analysis.attribution",
        "leaksite_capture",
        0.5,
        6,
    ),
    _RelSpec(
        "leaked_cred",
        "campaign",
        RelationshipType.ASSOCIATED_WITH,
        _at(*_D5, 7, 35),
        "ingestion.darkweb",
        "leaksite_capture",
        0.6,
        6,
    ),
    _RelSpec(
        "actor_alias",
        "threat_actor",
        RelationshipType.ASSOCIATED_WITH,
        _at(*_D5, 7, 36),
        "ingestion.darkweb",
        "leaksite_capture",
        0.5,
        6,
    ),
)

# -- Findings — confirmed (direct) and probabilistic (attribution/family), separated (R4). ---------
_CONFIRMED_FINDING_SPECS: tuple[_FindingSpec, ...] = (
    _FindingSpec(
        "phish_eml",
        "ingestion.email",
        "high",
        "Phishing email delivered from a spoofed accounts-payable sender",
        "A BEC invoice-lure was delivered from accounts-payable@evil-phish.example carrying a "
        "credential-harvest link to evil-phish.example.",
        _at(*_D1, 8, 12),
    ),
    _FindingSpec(
        "signin_log",
        "ingestion.cloud",
        "high",
        "Anomalous sign-in to the victim account from 198.51.100.23",
        "The victim account authenticated from an unexpected source IP inconsistent with prior "
        "sign-in geography, and a session token was issued.",
        _at(*_D2, 9, 36),
    ),
    _FindingSpec(
        "edr_telemetry",
        "ingestion.edr",
        "critical",
        "Encryptor executed with mass file modification on FIN-WS-014",
        "A process ran from C:\\Windows\\Temp and modified a large number of files in a short "
        "window, consistent with bulk encryption.",
        _at(*_D4, 2, 30),
    ),
    _FindingSpec(
        "ransom_note",
        "analysis.crypto",
        "high",
        "Ransom note dropped naming an extortion wallet",
        "A RESTORE-FILES.txt note was written to the drop directory demanding payment to a single "
        "wallet address.",
        _at(*_D4, 3, 12),
    ),
)

_PROB_FINDING_SPECS: tuple[_ProbFindingSpec, ...] = (
    _ProbFindingSpec(
        "encryptor_sample",
        "analysis.classifier",
        "high",
        "Likely LockBit-family encryptor",
        "The encryptor's strings and behavioural signature match the LockBit family.",
        _at(*_D4, 2, 35),
        0.7,
        "family string + behavioural signature match",
        "single sample; family naming is unstandardized across vendors, so the label is indicative "
        "not conclusive",
    ),
    _ProbFindingSpec(
        "signin_log",
        "analysis.cloud",
        "medium",
        "Possible OAuth session-token theft enabling persistence",
        "Token issuance and an out-of-band access key are consistent with session-token theft used "
        "to establish persistence.",
        _at(*_D2, 9, 45),
        0.55,
        "anomalous token-issuance + persistence-artifact heuristic",
        "token replay was not directly observed; the access key alone is not proof of theft",
    ),
    _ProbFindingSpec(
        "leaksite_capture",
        "analysis.attribution",
        "medium",
        "Suspected attribution to a LockBit affiliate",
        "A leak-site listing claims Contoso Labs Ltd and its infrastructure overlaps known LockBit "
        "affiliate tooling.",
        _at(*_D5, 7, 40),
        0.5,
        "leak-site self-listing + infrastructure/tooling overlap",
        "a leak-site listing is a self-reported claim, not proof; attribution is probabilistic and "
        "awaits human review",
    ),
)


# ---------------------------------------------------------------------------
# get-or-create helpers — INSERT-only idempotency (R3-safe), mirroring scripts.seed_case.
# ---------------------------------------------------------------------------


def _ensure_case(session: Session) -> bool:
    """Create the lab case root if absent (matched by id or unique case_number). Returns created."""
    if session.get(Case, LAB_RANSOMWARE_CASE_ID) is not None:
        return False
    if (
        session.scalar(select(Case).where(Case.case_number == LAB_RANSOMWARE_CASE_NUMBER))
        is not None
    ):
        return False
    session.add(
        Case(
            id=LAB_RANSOMWARE_CASE_ID,
            case_number=LAB_RANSOMWARE_CASE_NUMBER,
            title=LAB_RANSOMWARE_CASE_TITLE,
            classification="restricted",
            opened_at=_at(*_D1, 7, 45),
            opened_by=_SEED_ACTOR,
        )
    )
    session.flush()
    return True


def _get_or_create_evidence(session: Session, spec: _EvidenceSpec) -> tuple[Evidence, bool]:
    """Get (by case+sha256) or create an evidence row. Custody is written ONLY on creation (R3).

    The SHA-256 is the natural key (R2): a re-run finds the same acquired object and never re-adds
    its append-only ACQUIRED→ANALYZED chain (a second ACQUIRED would be rejected anyway).
    """
    existing = session.scalar(
        select(Evidence).where(
            Evidence.case_id == LAB_RANSOMWARE_CASE_ID, Evidence.sha256 == spec.sha256
        )
    )
    if existing is not None:
        return existing, False
    ev = Evidence(
        case_id=LAB_RANSOMWARE_CASE_ID,
        original_filename=spec.filename,
        evidence_type=spec.evidence_type,
        sha256=spec.sha256,
        size_bytes=spec.size_bytes,
        storage_uri=f"s3://qaif-lab-ransomware/{spec.filename}",
        storage_version_id=f"ver-{spec.sha256[:8]}",
        acquired_at=spec.acquired_at,
        acquired_at_original_tz=_TZ_UTC,
        acquired_by=_SEED_ACTOR,
        source_description=spec.source_description,
    )
    session.add(ev)
    session.flush()
    # Append-only custody (R3): ACQUIRED shortly after acquisition, then ANALYZED by the analyst.
    append_custody_entry(
        session,
        evidence_id=ev.id,
        case_id=LAB_RANSOMWARE_CASE_ID,
        action=CustodyAction.ACQUIRED,
        actor=_SEED_ACTOR,
        recorded_at=spec.acquired_at + timedelta(minutes=10),
    )
    append_custody_entry(
        session,
        evidence_id=ev.id,
        case_id=LAB_RANSOMWARE_CASE_ID,
        action=CustodyAction.ANALYZED,
        actor=_ANALYST_ACTOR,
        recorded_at=spec.acquired_at + timedelta(hours=2),
    )
    return ev, True


def _get_or_create_entity(session: Session, spec: _EntitySpec) -> tuple[Entity, bool]:
    """Get (by case+type+normalized_value) or create an entity. ``confidence`` decides tier (R4).

    ``normalized_value`` is computed by the contract's canonicalizer (so a wallet is EIP-55'd, a
    domain IDN-folded, a hash lower-cased) — the unique key ``(case, type, normalized_value)`` makes
    creation idempotent. ``last_seen`` equals ``first_seen`` so each node emits one timeline event.
    """
    normalized = normalize_value(spec.entity_type, spec.value)
    existing = session.scalar(
        select(Entity).where(
            Entity.case_id == LAB_RANSOMWARE_CASE_ID,
            Entity.entity_type == spec.entity_type.value,
            Entity.normalized_value == normalized,
        )
    )
    if existing is not None:
        return existing, False
    ent = Entity(
        case_id=LAB_RANSOMWARE_CASE_ID,
        entity_type=spec.entity_type.value,
        value=spec.value,
        normalized_value=normalized,
        first_seen=spec.first_seen,
        first_seen_original_tz=_TZ_UTC,
        last_seen=spec.first_seen,
        last_seen_original_tz=_TZ_UTC,
        source_module=spec.source_module,
        attributes=spec.attributes,
        confidence=spec.confidence,
    )
    session.add(ent)
    session.flush()
    return ent, True


def _ensure_relationship(
    session: Session, spec: _RelSpec, *, source_id: int, target_id: int, evidence_id: int
) -> bool:
    """Create a relationship if no matching (case, source, target, rel_type) edge exists (R4)."""
    existing = session.scalar(
        select(Relationship).where(
            Relationship.case_id == LAB_RANSOMWARE_CASE_ID,
            Relationship.source_entity_id == source_id,
            Relationship.target_entity_id == target_id,
            Relationship.rel_type == spec.rel_type.value,
        )
    )
    if existing is not None:
        return False
    session.add(
        Relationship(
            case_id=LAB_RANSOMWARE_CASE_ID,
            source_entity_id=source_id,
            target_entity_id=target_id,
            rel_type=spec.rel_type.value,
            observed_at=spec.observed_at,
            observed_at_original_tz=_TZ_UTC,
            source_module=spec.source_module,
            evidence_id=evidence_id,
            confidence=spec.confidence,
        )
    )
    return True


def _ensure_finding(session: Session, spec: _FindingSpec, *, evidence_id: int) -> bool:
    """Create a CONFIRMED finding (R4: no confidence) if none with this (case, title) exists."""
    existing = session.scalar(
        select(Finding).where(
            Finding.case_id == LAB_RANSOMWARE_CASE_ID, Finding.title == spec.title
        )
    )
    if existing is not None:
        return False
    session.add(
        Finding(
            case_id=LAB_RANSOMWARE_CASE_ID,
            evidence_id=evidence_id,
            module_id=spec.module_id,
            severity=spec.severity,
            title=spec.title,
            description=spec.description,
            observed_at=spec.observed_at,
            observed_at_original_tz=_TZ_UTC,
        )
    )
    return True


def _ensure_probabilistic_finding(
    session: Session, spec: _ProbFindingSpec, *, evidence_id: int
) -> bool:
    """Create a PROBABILISTIC finding (separate table, R4) if none with this (case,title) exists."""
    existing = session.scalar(
        select(ProbabilisticFinding).where(
            ProbabilisticFinding.case_id == LAB_RANSOMWARE_CASE_ID,
            ProbabilisticFinding.title == spec.title,
        )
    )
    if existing is not None:
        return False
    session.add(
        ProbabilisticFinding(
            case_id=LAB_RANSOMWARE_CASE_ID,
            evidence_id=evidence_id,
            module_id=spec.module_id,
            severity=spec.severity,
            title=spec.title,
            description=spec.description,
            observed_at=spec.observed_at,
            observed_at_original_tz=_TZ_UTC,
            confidence=spec.confidence,
            method_description=spec.method_description,
            limitations=spec.limitations,
        )
    )
    return True


# ---------------------------------------------------------------------------
# The seed — build the kill chain from the specs through the get-or-create helpers.
# ---------------------------------------------------------------------------


def seed_ransomware_lab(session: Session) -> int:
    """Idempotently build the whole kill-chain lab case (INSERT-only). Returns rows inserted.

    Get-or-create throughout: a fresh DB gets the full scenario; a DB holding an earlier version
    gets only the missing rows appended (R3-safe, never re-appending custody). The caller owns the
    commit. Offline — this touches only Postgres via the passed session.
    """
    inserted = int(_ensure_case(session))

    evidence: dict[str, Evidence] = {}
    for ev_spec in _EVIDENCE_SPECS:
        ev, created = _get_or_create_evidence(session, ev_spec)
        evidence[ev_spec.key] = ev
        inserted += int(created)

    entities: dict[str, Entity] = {}
    for ent_spec in _ENTITY_SPECS:
        ent, created = _get_or_create_entity(session, ent_spec)
        entities[ent_spec.key] = ent
        inserted += int(created)

    for rel_spec in _RELATIONSHIP_SPECS:
        inserted += int(
            _ensure_relationship(
                session,
                rel_spec,
                source_id=entities[rel_spec.source_key].id,
                target_id=entities[rel_spec.target_key].id,
                evidence_id=evidence[rel_spec.evidence_key].id,
            )
        )

    for find_spec in _CONFIRMED_FINDING_SPECS:
        inserted += int(
            _ensure_finding(session, find_spec, evidence_id=evidence[find_spec.evidence_key].id)
        )

    for prob_spec in _PROB_FINDING_SPECS:
        inserted += int(
            _ensure_probabilistic_finding(
                session, prob_spec, evidence_id=evidence[prob_spec.evidence_key].id
            )
        )

    # R10: record the seed/enrich as a state-changing action — only when something was inserted, so
    # a no-op re-run does not grow the (append-only) audit log.
    if inserted:
        record_audit(
            session,
            actor=_SEED_ACTOR,
            action="lab.seed",
            target=f"case:{LAB_RANSOMWARE_CASE_ID}",
            case_id=LAB_RANSOMWARE_CASE_ID,
            occurred_at=datetime.now(UTC),
            details=f"synthetic BEC-to-ransomware training lab seeded/enriched ({inserted} row(s)) "
            "via labs.ransomware.scenario",
        )
    session.flush()
    return inserted


def reconcile_timeline(session: Session) -> TimelineResult:
    """Run the REAL timeline module over the seeded rows (read-only) to confirm the ordering."""
    config = TimelineConfig()
    source = PostgresTimelineSource(session, config)
    return CorrelationTimelineModule(source, config).reconcile_case(LAB_RANSOMWARE_CASE_ID)


def project_graph() -> tuple[int, int]:
    """Project the lab case graph into Neo4j via the real 4.1 projection; return (nodes, edges)."""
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
            report = module.rebuild_case(LAB_RANSOMWARE_CASE_ID)
        return len(report.plan.nodes), len(report.plan.edges)
    finally:
        backend.close()
        engine.dispose()


# ---------------------------------------------------------------------------
# Expected shape — exposed as data so the solution key / test (next stages) can assert it.
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ExpectedShape:
    """The expected graph/evidence shape of the seeded lab, derived from the specs (not hand-typed).

    A test or the solution key asserts the live case matches this: the exact entity/relationship
    TYPES used, the per-tier counts (R4 split), the evidence count, and the ordered stage narrative.
    """

    case_id: int
    entity_types: tuple[str, ...]
    relationship_types: tuple[str, ...]
    entities_confirmed: int
    entities_probabilistic: int
    relationships_confirmed: int
    relationships_probabilistic: int
    findings_confirmed: int
    findings_probabilistic: int
    evidence_items: int
    stages: tuple[str, ...]


def expected_shape() -> ExpectedShape:
    """Compute the expected shape from the declared specs (the single source of truth)."""
    return ExpectedShape(
        case_id=LAB_RANSOMWARE_CASE_ID,
        entity_types=tuple(sorted({s.entity_type.value for s in _ENTITY_SPECS})),
        relationship_types=tuple(sorted({s.rel_type.value for s in _RELATIONSHIP_SPECS})),
        entities_confirmed=sum(1 for s in _ENTITY_SPECS if s.confidence is None),
        entities_probabilistic=sum(1 for s in _ENTITY_SPECS if s.confidence is not None),
        relationships_confirmed=sum(1 for s in _RELATIONSHIP_SPECS if s.confidence is None),
        relationships_probabilistic=sum(1 for s in _RELATIONSHIP_SPECS if s.confidence is not None),
        findings_confirmed=len(_CONFIRMED_FINDING_SPECS),
        findings_probabilistic=len(_PROB_FINDING_SPECS),
        evidence_items=len(_EVIDENCE_SPECS),
        stages=KILL_CHAIN_STAGES,
    )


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


def _read_counts(session: Session) -> _Counts:
    """Read the lab case's per-tier / per-table counts (tier = confidence-is-NULL, R4)."""

    def _count(model: type[Any], *conds: Any) -> int:  # noqa: ANN401 — generic SQLAlchemy count
        return int(
            session.scalar(
                select(func.count())
                .select_from(model)
                .where(model.case_id == LAB_RANSOMWARE_CASE_ID, *conds)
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
    )


def _verify_all_custody(session: Session) -> tuple[int, int]:
    """Walk every evidence custody chain (R3, read-only); return (valid_count, total_count)."""
    evidence_ids = list(
        session.scalars(select(Evidence.id).where(Evidence.case_id == LAB_RANSOMWARE_CASE_ID)).all()
    )
    valid = sum(1 for ev_id in evidence_ids if verify_chain(session, ev_id).valid)
    return valid, len(evidence_ids)


def _print_summary(
    *,
    inserted: int,
    counts: _Counts,
    timeline: TimelineResult,
    custody_valid: int,
    custody_total: int,
    graph_nodes: int | None,
    graph_edges: int | None,
    graph_error: str | None,
) -> None:
    """Print the case id + a one-block, human-readable summary of the seeded kill chain."""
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
        "=" * 78,
        f"QAIF ransomware lab {action}",
        "-" * 78,
        f"  case_id      : {LAB_RANSOMWARE_CASE_ID}",
        f"  case_number  : {LAB_RANSOMWARE_CASE_NUMBER}",
        f"  title        : {LAB_RANSOMWARE_CASE_TITLE}",
        "-" * 78,
        f"  entities     : {counts.entities_confirmed} confirmed + "
        f"{counts.entities_probabilistic} probabilistic (both tiers, R4)",
        f"  relationships: {counts.relationships_confirmed} confirmed + "
        f"{counts.relationships_probabilistic} probabilistic (solid + dashed edges)",
        f"  findings     : {counts.findings_confirmed} confirmed + "
        f"{counts.findings_probabilistic} probabilistic (separate tables, R4)",
        f"  evidence     : {counts.evidence} item(s) — SHA-256 (R2) + append-only custody (R3)",
        f"  custody      : {custody_valid}/{custody_total} chain(s) verify valid (R3)",
        f"  timeline     : {len(timeline.events)} event(s), chronological (R8)",
        f"  graph        : {graph_line}",
        "-" * 78,
        "  Kill chain:",
        *[f"    {stage}" for stage in KILL_CHAIN_STAGES],
        "-" * 78,
        f"  Load in the frontend / API:  case {LAB_RANSOMWARE_CASE_ID}",
        "=" * 78,
        "",
    ]
    print("\n".join(lines))  # noqa: T201 — this IS the operator-facing output


def main() -> int:
    """Seed (idempotently) the ransomware lab, project its graph, print the case id + summary."""
    load_env()  # so `python -m labs.ransomware.scenario` picks up the local .env (dev, R7)
    engine = _engine_from_url(_database_url())
    graph_error: str | None = None
    graph_nodes: int | None = None
    graph_edges: int | None = None
    try:
        with session_factory(engine)() as session:
            inserted = seed_ransomware_lab(session)
            session.commit()
            timeline = reconcile_timeline(session)
            counts = _read_counts(session)
            custody_valid, custody_total = _verify_all_custody(session)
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
        custody_valid=custody_valid,
        custody_total=custody_total,
        graph_nodes=graph_nodes,
        graph_edges=graph_edges,
        graph_error=graph_error,
    )
    # Exit non-zero ONLY if the graph projection was requested but failed, so the operator notices.
    return 1 if graph_error is not None else 0


if __name__ == "__main__":
    sys.exit(main())
