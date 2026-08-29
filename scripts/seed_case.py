"""Seed ONE rich demo/lab case into Postgres + project its graph into Neo4j (dev/lab only).

Purpose
-------
Give the frontend and the training lab a single, *referable* case (id ``700001``) whose every
console view renders REAL data produced by the platform's real code paths — never hand-forged JSON.
The case is deliberately full-coverage so each view has something to show:

* **Timeline** exercises ALL FOUR of Layer 4.2's ambiguity kinds, each arising from genuine event
  geometry (not a flag we set): ``assumed_tz`` (an entity whose source recorded no timezone),
  ``tie`` (two entities first-seen at the identical UTC instant), ``clock_skew`` (two entities from
  DIFFERENT source modules one second apart — within the skew threshold, so order is uncertain),
  and ``precision_overlap`` (two day-precision darkweb entities on the same day, whose windows
  overlap so relative order is indeterminate).
* **Graph** has a fuller network — IPs, domains, a URL, a file hash, a wallet, an onion address and
  weak-identity actor/victim/family/alias nodes — across BOTH tiers, with confirmed (solid) and
  probabilistic (dashed) relationships both present.
* **Diamond model** populates all four vertices tier-correctly: a confirmed VictimOrg (victim), a
  PROBABILISTIC ThreatActor/Alias (adversary — the R4 guardrail: attribution renders probabilistic,
  never confirmed), a MalwareFamily + capability findings (capability), and the IPs/domains
  (infrastructure).
* **Threats/findings** has several confirmed AND several probabilistic findings (R4 separation).
* **Evidence/custody** has three evidence items, each with a real SHA-256 (R2) and an append-only
  ACQUIRED→ANALYZED custody chain (R3).
* **AI suggestions** keeps at least one PENDING row so the R6 review queue has a live item to demo.

This is GLUE, not application surface: it is never imported by the API and exposes no route; the
only way to run it is ``python -m scripts.seed_case``. All connection settings come from the
environment (R7) — no secret in code.

Idempotency (INSERT-only, so R3 is never weakened)
--------------------------------------------------
Running twice must not duplicate, and it must NEVER clear+reseed: custody (R3) is append-only *at
the database level* — migration ``0004`` installs a trigger that RAISES on ``UPDATE``/``DELETE``/
``TRUNCATE`` for EVERY role including the owner, and every ``case_id``/``evidence_id`` FK is
``ondelete=RESTRICT`` — so once a case has custody rows there is no role that can delete them.

The seed therefore builds the case with **get-or-create per row** (query by natural key, INSERT only
when absent). This means:

* on a fresh database it creates the whole rich case;
* on a database that already holds an earlier (smaller) version of the case it APPENDS only the rows
  that are missing — a real enrichment, INSERT-only, never touching a committed custody/finding row;
* a custody chain is written ONLY when its evidence row is newly created, so re-runs never re-append
  custody (which R3 would reject anyway).

The demo data is synthetic (the lab victim is INVENTED, per CLAUDE.md §1), so nothing of value is at
risk; the discipline exists to honour R3, not to protect the data.

Configuration (R7 — env only)
------------------------------
* ``DATABASE_URL`` (preferred) or ``APP_DATABASE_URL`` — Postgres. The owner is used by preference:
  seeding legitimately INSERTs across every case table, the same admin footing migrations run on.
* ``NEO4J_URI`` / ``NEO4J_USER`` / ``NEO4J_PASSWORD`` — the graph mirror. If Neo4j is down the
  Postgres seed still stands and the failure is surfaced (never swallowed): ``/graph`` reads
  entities/relationships from Postgres regardless.
"""

from __future__ import annotations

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
# The single, fixed demo case. FIXED so the frontend/lab can hardcode a target.
# ---------------------------------------------------------------------------
DEMO_CASE_ID = 700001
DEMO_CASE_NUMBER = "QAIF-DEMO-2026-001"
DEMO_CASE_TITLE = "Demo — C2 ransomware investigation (synthetic dev/lab case)"

# The actor recorded on the R10 audit row for the seed action, and the custody/entity provenance.
_SEED_ACTOR = "scripts.seed_case"

# The synthetic timezone marker meaning "the source recorded no timezone" (drives assumed_tz). It is
# one of the timeline module's assumed-tz markers, so storing it is the honest way to say "unknown"
# without inventing a zone (R8) — the reconciler surfaces it as a genuine ambiguity.
_TZ_UNRECORDED = "unknown"
_TZ_UTC = "UTC"

# Day 1 of the incident (all times UTC; R8). A second-precision axis unless a source is coarser.
_D1: tuple[int, int, int] = (2026, 5, 1)
# Day 2 — the two darkweb (day-precision) events live here alone, so their day-wide windows overlap
# only each other (one precision_overlap pair), never the day-1 events.
_D2: tuple[int, int, int] = (2026, 5, 2)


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
    """Create the case root if absent (matched by id or unique case_number). Returns created?."""
    if session.get(Case, DEMO_CASE_ID) is not None:
        return False
    if session.scalar(select(Case).where(Case.case_number == DEMO_CASE_NUMBER)) is not None:
        return False
    session.add(
        Case(
            id=DEMO_CASE_ID,
            case_number=DEMO_CASE_NUMBER,
            title=DEMO_CASE_TITLE,
            classification="restricted",
            opened_at=_at(*_D1, 8, 0),
            opened_by=_SEED_ACTOR,
        )
    )
    session.flush()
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
        select(Evidence).where(Evidence.case_id == DEMO_CASE_ID, Evidence.sha256 == sha256)
    )
    if existing is not None:
        return existing, False
    ev = Evidence(
        case_id=DEMO_CASE_ID,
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
            case_id=DEMO_CASE_ID,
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

    ``normalized_value`` equals ``value`` here (these synthetic values are already canonical); the
    unique key ``(case, type, normalized_value)`` makes creation idempotent. ``last_seen`` is set
    equal to ``first_seen`` so each entity contributes exactly one, predictable timeline event.
    """
    existing = session.scalar(
        select(Entity).where(
            Entity.case_id == DEMO_CASE_ID,
            Entity.entity_type == entity_type,
            Entity.normalized_value == value,
        )
    )
    if existing is not None:
        return existing, False
    ent = Entity(
        case_id=DEMO_CASE_ID,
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
            Relationship.case_id == DEMO_CASE_ID,
            Relationship.source_entity_id == source_id,
            Relationship.target_entity_id == target_id,
            Relationship.rel_type == rel_type,
        )
    )
    if existing is not None:
        return False
    session.add(
        Relationship(
            case_id=DEMO_CASE_ID,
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
        select(Finding).where(Finding.case_id == DEMO_CASE_ID, Finding.title == title)
    )
    if existing is not None:
        return False
    session.add(
        Finding(
            case_id=DEMO_CASE_ID,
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
            ProbabilisticFinding.case_id == DEMO_CASE_ID, ProbabilisticFinding.title == title
        )
    )
    if existing is not None:
        return False
    session.add(
        ProbabilisticFinding(
            case_id=DEMO_CASE_ID,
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
            AiSuggestion.case_id == DEMO_CASE_ID, AiSuggestion.prompt_hash == prompt_hash
        )
    )
    if existing is not None:
        return False
    session.add(
        AiSuggestion(
            case_id=DEMO_CASE_ID,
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
# The rich case, declared as data and built through the get-or-create helpers.
# ---------------------------------------------------------------------------


@dataclass
class _Seeded:
    """The entities/evidence created-or-found, keyed for relationship/finding wiring."""

    evidence: dict[str, Evidence]
    entities: dict[str, Entity]
    inserted: int


def _seed_evidence(session: Session) -> tuple[dict[str, Evidence], int]:
    """Three evidence items, each SHA-256'd (R2) with an ACQUIRED→ANALYZED custody chain (R3)."""
    inserted = 0
    specs = [
        # (key, filename, type, sha256, size, acquired_at, source, acquire_min, analyze)
        ("pcap", "capture.pcap", "pcap", "a" * 64, 2048, _at(*_D1, 7, 0), "host-42 span port"),
        ("mem", "memory.dmp", "memory", "b" * 64, 8192, _at(*_D1, 7, 5), "host-42 RAM image"),
        (
            "sample",
            "sample.bin",
            "sample",
            "e" * 64,
            4096,
            _at(*_D1, 7, 10),
            "host-42 dropped file",
        ),
    ]
    evidence: dict[str, Evidence] = {}
    for key, filename, etype, sha, size, acquired, source in specs:
        ev, created = _get_or_create_evidence(
            session,
            filename=filename,
            evidence_type=etype,
            sha256=sha,
            size_bytes=size,
            acquired_at=acquired,
            acquired_by=_SEED_ACTOR,
            source_description=source,
            custody=[
                (CustodyAction.ACQUIRED, _SEED_ACTOR, acquired + timedelta(minutes=10)),
                (CustodyAction.ANALYZED, "analyst", _at(*_D1, 8, 30)),
            ],
        )
        evidence[key] = ev
        inserted += int(created)
    return evidence, inserted


def _seed_entities(session: Session) -> tuple[dict[str, Entity], int]:
    """The fuller entity network across both tiers and the types each console view needs.

    Every event time is chosen so the timeline surfaces EXACTLY the four intended ambiguities and no
    accidental extras: only the 09:00:00 pair shares a UTC instant (tie), only the 11:00:00/11:00:01
    pair is a sub-threshold cross-source gap (clock_skew), and only the two day-precision darkweb
    entities (on day 2) share a window (precision_overlap). All others are ≥ 60 s apart.
    """
    inserted = 0
    entities: dict[str, Entity] = {}
    # (key, type, value, first_seen, source_module, confidence, original_tz)
    specs: list[tuple[str, str, str, datetime, str, float | None, str]] = [
        # -- the tie + assumed_tz pair (identical UTC; the IP's source recorded no tz) ------------
        ("domain", "Domain", "evil.example", _at(*_D1, 9, 0), "analysis.ioc", None, _TZ_UTC),
        ("ip", "IP", "203.0.113.9", _at(*_D1, 9, 0), "analysis.ioc", 0.6, _TZ_UNRECORDED),
        # -- more infra / IOCs (confirmed + probabilistic), spaced so no pair is ambiguous -------
        (
            "url",
            "URL",
            "http://evil.example/payload.bin",
            _at(*_D1, 9, 5),
            "analysis.ioc",
            None,
            _TZ_UTC,
        ),
        ("ip2", "IP", "198.51.100.7", _at(*_D1, 9, 7), "analysis.osint", 0.55, _TZ_UTC),
        ("domain2", "Domain", "cdn.evil.example", _at(*_D1, 9, 9), "analysis.osint", None, _TZ_UTC),
        (
            "filehash",
            "FileHash",
            "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",  # noqa: E501  # noqa: E501  # pragma: allowlist secret
            _at(*_D1, 9, 11),
            "analysis.sandbox",
            None,
            _TZ_UTC,
        ),
        (
            "wallet",
            "Wallet",
            "0x8576aCC5C05D6Ce88f4e49bf65BDF0C62F91353C",  # pragma: allowlist secret
            _at(*_D1, 9, 13),
            "analysis.crypto",
            0.6,
            _TZ_UTC,
        ),
        # -- diamond: victim (confirmed) + adversary (PROBABILISTIC, R4) + capability -----------
        (
            "victim",
            "VictimOrg",
            "Contoso Financial Group",
            _at(*_D1, 9, 15),
            "analysis.osint",
            None,
            _TZ_UTC,
        ),
        (
            "actor",
            "ThreatActor",
            "Wizard Spider (suspected)",
            _at(*_D1, 9, 17),
            "analysis.attribution",
            0.5,
            _TZ_UTC,
        ),
        ("family", "MalwareFamily", "Conti", _at(*_D1, 9, 19), "analysis.classifier", 0.7, _TZ_UTC),
        # -- the clock_skew pair: DIFFERENT sources, 1 s apart, within the 2 s threshold ---------
        ("ip3", "IP", "203.0.113.50", _at(*_D1, 11, 0, 0), "analysis.ioc", 0.5, _TZ_UTC),
        (
            "domain3",
            "Domain",
            "beacon.evil.example",
            _at(*_D1, 11, 0, 1),
            "analysis.osint",
            None,
            _TZ_UTC,
        ),
        # -- the precision_overlap pair: two day-precision darkweb entities, alone on day 2 ------
        (
            "onion",
            "OnionAddress",
            "qaifdemoonionv3exampleaddressabcdefghijklmnopqrstuvwx.onion",  # noqa: E501  # noqa: E501  # pragma: allowlist secret
            _at(*_D2, 10, 0),
            "ingestion.darkweb",
            None,
            _TZ_UTC,
        ),
        ("alias", "Alias", "big_boss", _at(*_D2, 14, 0), "ingestion.darkweb", 0.5, _TZ_UTC),
    ]
    for key, etype, value, first_seen, source, confidence, tz in specs:
        ent, created = _get_or_create_entity(
            session,
            entity_type=etype,
            value=value,
            first_seen=first_seen,
            source_module=source,
            confidence=confidence,
            original_tz=tz,
        )
        entities[key] = ent
        inserted += int(created)
    return entities, inserted


def _seed_relationships(session: Session, seeded: _Seeded) -> int:
    """Confirmed (solid) and probabilistic (dashed) edges — both tiers visible in the graph."""
    e = seeded.entities
    ev = seeded.evidence
    inserted = 0
    # (source, target, rel_type, observed_at, source_module, evidence, confidence)
    specs: list[tuple[str, str, str, datetime, str, str, float | None]] = [
        ("domain", "ip", "RESOLVED_TO", _at(*_D1, 9, 30), "analysis.ioc", "pcap", None),
        ("domain", "ip2", "RESOLVED_TO", _at(*_D1, 9, 32), "analysis.osint", "pcap", None),
        ("ip", "url", "CONNECTED_TO", _at(*_D1, 9, 34), "analysis.ioc", "pcap", None),
        ("ip3", "domain3", "CONNECTED_TO", _at(*_D1, 9, 43), "analysis.ioc", "pcap", None),
        # probabilistic (dashed) edges — each carries a confidence:
        (
            "filehash",
            "family",
            "CLASSIFIED_AS",
            _at(*_D1, 9, 36),
            "analysis.classifier",
            "sample",
            0.7,
        ),
        ("ip2", "family", "ASSOCIATED_WITH", _at(*_D1, 9, 38), "analysis.osint", "pcap", 0.5),
        ("actor", "ip", "CONTROLS", _at(*_D1, 9, 39), "analysis.attribution", "pcap", 0.5),
        ("actor", "victim", "CLAIMED", _at(*_D1, 9, 41), "analysis.attribution", "mem", 0.5),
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
    """Several confirmed and several probabilistic findings (R4 separation; fuller Threats view)."""
    ev = seeded.evidence
    inserted = 0
    confirmed = [
        (
            "pcap",
            "analysis.ioc",
            "high",
            "Known-bad C2 domain contacted",
            "Host resolved evil.example and beaconed to 203.0.113.9.",
            _at(*_D1, 9, 40),
        ),
        (
            "sample",
            "analysis.classifier",
            "high",
            "Malware family identified: Conti ransomware",
            "Dropped sample matched Conti family signatures on disk.",
            _at(*_D1, 9, 50),
        ),
        (
            "pcap",
            "analysis.ioc",
            "medium",
            "C2 beacon interval established at 60s",
            "Periodic beaconing at a fixed 60-second interval was confirmed in the capture.",
            _at(*_D1, 9, 52),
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
            "sample",
            "analysis.classifier",
            "medium",
            "Likely Conti-family sample",
            "Classifier matched family strings and import hashes.",
            _at(*_D1, 9, 45),
            0.82,
            "string + import hashing",
            "training set is partial; family naming is unstandardized across vendors",
        ),
        (
            "pcap",
            "analysis.attribution",
            "medium",
            "Suspected attribution to Wizard Spider",
            "Infrastructure and tooling overlap suggest a Wizard Spider affiliate.",
            _at(*_D1, 9, 54),
            0.5,
            "structural + temporal signal convergence",
            "attribution is probabilistic and awaits human review; overlap is not proof",
        ),
        (
            "mem",
            "analysis.osint",
            "low",
            "Possible data exfiltration to 198.51.100.7",
            "Outbound volume to 198.51.100.7 is consistent with staging/exfil.",
            _at(*_D1, 9, 56),
            0.45,
            "netflow volume heuristic",
            "volume alone does not confirm exfiltration; payload was not recovered",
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
    """At least one PENDING AI suggestion so the R6 review queue has a live item to review."""
    ev = seeded.evidence
    inserted = 0
    specs = [
        (
            "c" * 64,
            "Pivot on the shared C2 infrastructure — 203.0.113.9 and 198.51.100.7 co-occur.",
            "Two independent sources converge on the same actor infrastructure.",
            [ev["pcap"].id],
            _at(*_D1, 10, 0),
        ),
        (
            "d" * 64,
            "Subpoena the exchange behind wallet 0x8576…353C for deposit KYC.",
            "The wallet received a payment near the beacon window; the exchange may hold KYC.",
            [ev["sample"].id],
            _at(*_D1, 10, 5),
        ),
    ]
    for prompt_hash, output_text, reasoning, cited, created_at in specs:
        inserted += int(
            _ensure_suggestion(
                session,
                prompt_hash=prompt_hash,
                output_text=output_text,
                reasoning=reasoning,
                cited_evidence_ids=cited,
                created_at=created_at,
            )
        )
    return inserted


def seed_case(session: Session) -> int:
    """Idempotently build the whole rich case (INSERT-only). Returns the number of rows inserted.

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
            target=f"case:{DEMO_CASE_ID}",
            case_id=DEMO_CASE_ID,
            occurred_at=datetime.now(UTC),
            details=f"synthetic dev/lab demo case seeded/enriched ({inserted} row(s)) via "
            "scripts.seed_case",
        )
    session.flush()
    return inserted


def reconcile_timeline(session: Session) -> TimelineResult:
    """Run the REAL timeline module over the seeded rows (read-only) to confirm the ambiguities."""
    config = TimelineConfig()
    source = PostgresTimelineSource(session, config)
    return CorrelationTimelineModule(source, config).reconcile_case(DEMO_CASE_ID)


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
            report = module.rebuild_case(DEMO_CASE_ID)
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
    """Read the demo case's per-tier / per-table counts (tier = confidence-is-NULL, R4)."""

    def _count(model: type[Any], *conds: Any) -> int:  # noqa: ANN401 — generic SQLAlchemy count
        return int(
            session.scalar(
                select(func.count()).select_from(model).where(model.case_id == DEMO_CASE_ID, *conds)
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
    """Print the case id + a one-block, human-readable summary of what is in the demo case."""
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
        f"QAIF demo case {action}",
        "-" * 74,
        f"  case_id      : {DEMO_CASE_ID}",
        f"  case_number  : {DEMO_CASE_NUMBER}",
        f"  title        : {DEMO_CASE_TITLE}",
        "-" * 74,
        f"  entities     : {counts.entities_confirmed} confirmed + "
        f"{counts.entities_probabilistic} probabilistic (both tiers, R4)",
        f"  relationships: {counts.relationships_confirmed} confirmed + "
        f"{counts.relationships_probabilistic} probabilistic (solid + dashed edges)",
        f"  findings     : {counts.findings_confirmed} confirmed + "
        f"{counts.findings_probabilistic} probabilistic (separate tables, R4)",
        f"  evidence     : {counts.evidence} item(s) — SHA-256 (R2) + append-only custody (R3)",
        f"  timeline     : {len(timeline.events)} event(s), {len(ambiguities)} ambiguity find(s)",
        f"                 kinds: {ambiguity_line}  "
        f"[{'ALL FOUR PRESENT' if all_four else 'INCOMPLETE'}]",
        f"  suggestions  : {counts.suggestions_total} total, {counts.suggestions_pending} pending "
        "(R6 review queue)",
        f"  graph        : {graph_line}",
        "-" * 74,
        f"  Load in the frontend / API:  case {DEMO_CASE_ID}",
        "=" * 74,
        "",
    ]
    print("\n".join(lines))  # noqa: T201 — this IS the operator-facing output


def main() -> int:
    """Seed (idempotently) the rich demo case, project its graph, print the case id + summary."""
    load_env()  # so `python -m scripts.seed_case` / `make seed` pick up the local .env (dev, R7)
    engine = _engine_from_url(_database_url())
    graph_error: str | None = None
    graph_nodes: int | None = None
    graph_edges: int | None = None
    try:
        with session_factory(engine)() as session:
            inserted = seed_case(session)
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
