"""Seed ONE real cryptocurrency funds-flow trace into the demo case (case ``700001``).

Purpose
-------
Enrich the single demo/lab case (:data:`scripts.seed_case.DEMO_CASE_ID`) with a REAL,
court-defensible funds-flow subgraph produced by the platform's own crypto-tracing
module — never hand-forged JSON. A crypto *reference* naming a public, OFAC-sanctioned
wallet is stored as an Evidence item under chain of custody (R1/R2/R3), and the
:class:`~modules.analysis.crypto.module.CryptoTraceModule` is run against the verified
COPY of that reference to produce the subgraph:

* ``Wallet`` entities (one per address reached), each PROBABILISTIC with a per-hop
  confidence (R4; deeper hops = lower confidence).
* ``Transaction`` entities (one per hop-producing transaction), same tier.
* ``Wallet --FUNDED--> Wallet`` relationships, same tier, citing the crypto reference.
* PROBABILISTIC findings (the trace summary + any truncation/failover notes), each with
  a non-empty ``method_description`` and ``limitations`` (R4).

Every emitted timestamp is UTC with its original zone preserved (R8), and the whole
ingest is recorded in the append-only audit log (R10).

The traced wallet is a REAL public sanctions indicator, not a secret (R7): it is an OFAC
SDN-listed, Lazarus/DPRK-associated Ethereum address. The reference is stored so this
synthetic dev/lab case has a genuine on-chain subgraph to render, without any real
victim's data.

Distinct from ``scripts.seed_case`` on purpose
----------------------------------------------
The synthetic seed (:mod:`scripts.seed_case`) is fully offline — it makes no network
call and is safe to run anywhere. THIS script makes LIVE Etherscan V2 calls to reconstruct
a real trace, so it is a separate, deliberate action: run ``python -m scripts.seed_case``
first to build the demo case, then ``python -m scripts.seed_crypto_trace`` to enrich it
with the live trace. It reuses the same get-or-create, custody, and Neo4j-projection
machinery as the synthetic seed.

Idempotency (INSERT-only, R3-safe; trace once, store once)
----------------------------------------------------------
The crypto reference's SHA-256 is deterministic (the reference bytes are fixed), so it is
the natural idempotency key. On the FIRST run the reference is absent: the live trace runs,
the reference + subgraph are stored in one transaction, and custody/audit are written. On
EVERY later run the reference is already present, so the whole ingest short-circuits to a
clean no-op **before any network call** — the live trace never re-runs, no duplicate rows
are appended, and the append-only custody chain is never touched.

Configuration (R7 — env only)
------------------------------
* ``DATABASE_URL`` / ``APP_DATABASE_URL`` — Postgres (shared with ``scripts.seed_case``).
* ``ETHERSCAN_API_KEY`` + ``EVM_*`` / ``CRYPTO_TRACE_*`` — the crypto module's live backend
  and caps, read via :meth:`CryptoTraceConfig.from_env`. No key or endpoint is hardcoded.
* ``NEO4J_URI`` / ``NEO4J_USER`` / ``NEO4J_PASSWORD`` — the graph mirror (projection is
  surfaced-but-non-fatal, exactly as in ``scripts.seed_case``).
"""

from __future__ import annotations

import json
import sys
import tempfile
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Protocol

from sqlalchemy import select
from sqlalchemy.orm import Session

from core.audit.log import record_audit
from core.contracts import Entity as ContractEntity
from core.contracts import (
    EntityType,
    ModuleResult,
)
from core.contracts import (
    Evidence as ContractEvidence,
)
from core.contracts import (
    Finding as ContractFinding,
)
from core.contracts import (
    Relationship as ContractRelationship,
)
from core.db.models import Entity, Evidence, ProbabilisticFinding, Relationship
from core.db.session import engine_from_url as _engine_from_url
from core.db.session import session_factory
from core.evidence.custody import append_custody_entry
from core.evidence.hashing import sha256_file
from core.evidence.models import CustodyAction
from core.evidence.view import EvidenceView
from modules.analysis.crypto import CryptoTraceConfig, CryptoTraceModule
from modules.analysis.crypto.engine import ProgressReporter
from scripts._env import load_env
from scripts.seed_case import (
    _SEED_ACTOR,
    DEMO_CASE_ID,
    _at,
    _database_url,
    _ensure_case,
    _get_or_create_evidence,
    project_graph,
)

# ---------------------------------------------------------------------------
# The real, public sanctions indicator to trace. NOT a secret (R7): an OFAC
# SDN-listed, Lazarus/DPRK-associated Ethereum address — public sanctions data.
# ---------------------------------------------------------------------------
_WALLET = "0x35fB6f6DB4fb05e6A4cE86f2C93691425626d4b1"  # pragma: allowlist secret
_CHAIN = "ethereum"
_DIRECTION = "both"
# A deliberately shallow bound for the demo trace: both directions to depth 2 keeps the
# live call volume small and the subgraph legible. The module's depth/breadth caps hold
# regardless; deeper traces are available by raising max_depth in the reference.
_MAX_DEPTH = 2

_PROVENANCE = (
    "OFAC SDN-listed address (Lazarus/DPRK-associated), public sanctions data — "
    "synthetic dev/lab case. Live Etherscan V2 funds-flow trace via analysis.crypto."
)
_REFERENCE_FILENAME = "ofac-lazarus-wallet.crypto-ref.json"
# One of the module's accepted crypto reference types (see CryptoTraceModule._CRYPTO_TYPES).
_REFERENCE_EVIDENCE_TYPE = "crypto-reference"
# A fixed acquisition instant (UTC; R8), so the reference is fully deterministic.
_ACQUIRED_AT = _at(2026, 5, 1, 7, 15)


class _TraceModule(Protocol):
    """The injection seam: anything that can run a trace like the real module.

    :class:`~modules.analysis.crypto.module.CryptoTraceModule` satisfies this
    structurally; unit tests pass a fake so the automated suite makes no live call.
    """

    def analyze(
        self,
        evidence: ContractEvidence,
        workdir: Path,
        progress: ProgressReporter | None = None,
    ) -> ModuleResult: ...


def _reference_payload() -> dict[str, object]:
    """The reference object the module's ``_parse_reference`` expects (chain/address/direction)."""
    return {
        "chain": _CHAIN,
        "address": _WALLET,  # pragma: allowlist secret
        "direction": _DIRECTION,
        "max_depth": _MAX_DEPTH,
    }


def _reference_bytes() -> bytes:
    """Deterministic bytes of the crypto reference (fixed => a stable SHA-256, R2)."""
    return (json.dumps(_reference_payload(), sort_keys=True, indent=2) + "\n").encode("utf-8")


def build_trace_module() -> CryptoTraceModule:
    """Build the REAL crypto module from the environment (R7: key/endpoints from env)."""
    return CryptoTraceModule(CryptoTraceConfig.from_env())


# ---------------------------------------------------------------------------
# Faithful, INSERT-only get-or-create for the CONTRACT objects the module emits.
# Same discipline as scripts.seed_case, but preserving the module's own
# normalized_value + both R8 timezone companions (never flattening them).
# ---------------------------------------------------------------------------


def _get_or_create_contract_entity(session: Session, entity: ContractEntity) -> tuple[Entity, bool]:
    """Get (by case+type+normalized_value) or create an entity from a contract Entity (R4/R8).

    Persists the module's OWN ``normalized_value`` (the EIP-55/base58 join key — never
    re-derived here) and BOTH timezone companions verbatim, so a re-ingest matches and the
    R8 provenance is preserved exactly as the module recorded it.
    """
    existing = session.scalar(
        select(Entity).where(
            Entity.case_id == DEMO_CASE_ID,
            Entity.entity_type == entity.entity_type.value,
            Entity.normalized_value == entity.normalized_value,
        )
    )
    if existing is not None:
        return existing, False
    row = Entity(
        case_id=DEMO_CASE_ID,
        entity_type=entity.entity_type.value,
        value=entity.value,
        normalized_value=entity.normalized_value,
        first_seen=entity.first_seen,
        first_seen_original_tz=entity.first_seen_original_tz,
        last_seen=entity.last_seen,
        last_seen_original_tz=entity.last_seen_original_tz,
        source_module=entity.source_module,
        attributes=dict(entity.attributes),
        confidence=entity.confidence,
    )
    session.add(row)
    session.flush()
    return row, True


def _get_or_create_funded(
    session: Session,
    *,
    source_id: int,
    target_id: int,
    relationship: ContractRelationship,
    evidence_id: int,
) -> bool:
    """Create a FUNDED edge for a wallet pair if none exists (idempotent, R4).

    The persisted natural key is ``(case, source, target, rel_type)``: multiple hops between
    the same pair collapse to one graph edge (the per-transaction detail lives on the
    ``Transaction`` entities). ``evidence_id`` cites the crypto-reference row (the DB edge's
    provenance FK); the on-chain txid is carried by the cited ``Transaction`` entity.
    """
    existing = session.scalar(
        select(Relationship).where(
            Relationship.case_id == DEMO_CASE_ID,
            Relationship.source_entity_id == source_id,
            Relationship.target_entity_id == target_id,
            Relationship.rel_type == relationship.relationship_type.value,
        )
    )
    if existing is not None:
        return False
    session.add(
        Relationship(
            case_id=DEMO_CASE_ID,
            source_entity_id=source_id,
            target_entity_id=target_id,
            rel_type=relationship.relationship_type.value,
            observed_at=relationship.timestamp,
            observed_at_original_tz=relationship.timestamp_original_tz,
            source_module=relationship.source_module,
            evidence_id=evidence_id,
            confidence=relationship.confidence,
        )
    )
    return True


def _finding_title(finding: ContractFinding, used: set[str]) -> str:
    """A stable, unique title for a probabilistic finding (the table keys idempotency on title)."""
    lead = finding.summary.split(". ", 1)[0].strip()
    base = f"[crypto funds-flow] {lead}"[:200]
    title = base
    suffix = 2
    while title in used:
        title = f"{base} (#{suffix})"
        suffix += 1
    used.add(title)
    return title


def _get_or_create_probabilistic_finding(
    session: Session,
    *,
    finding: ContractFinding,
    evidence_id: int,
    title: str,
    severity: str,
) -> bool:
    """Create a PROBABILISTIC finding (separate table, R4) from a contract Finding if absent."""
    if finding.output_type != "probabilistic" or finding.confidence is None:
        # The crypto module only emits probabilistic findings; a confirmed/confidence-less
        # one here is a contract violation — surface it, never coerce it (R4).
        raise ValueError(
            "crypto trace produced a non-probabilistic finding; refusing to store it as "
            "probabilistic (R4)"
        )
    existing = session.scalar(
        select(ProbabilisticFinding).where(
            ProbabilisticFinding.case_id == DEMO_CASE_ID,
            ProbabilisticFinding.title == title,
        )
    )
    if existing is not None:
        return False
    session.add(
        ProbabilisticFinding(
            case_id=DEMO_CASE_ID,
            evidence_id=evidence_id,
            module_id=finding.module_id,
            severity=severity,
            title=title,
            description=finding.summary,
            observed_at=finding.timestamp,
            observed_at_original_tz=finding.timestamp_original_tz,
            confidence=finding.confidence,
            method_description=finding.method_description,
            limitations=finding.limitations,
        )
    )
    return True


# ---------------------------------------------------------------------------
# The seed itself.
# ---------------------------------------------------------------------------


@dataclass
class CryptoTraceSeedResult:
    """What the crypto-trace seed created (or found already present)."""

    created: bool
    evidence_id: int
    sha256: str
    wallets: int
    transactions: int
    funded: int
    findings: int
    module_result: ModuleResult | None


def seed_crypto_trace(
    session: Session,
    *,
    module: _TraceModule | None = None,
    workdir: Path | None = None,
) -> CryptoTraceSeedResult:
    """Trace the OFAC wallet through the REAL module and store the subgraph (INSERT-only, R3-safe).

    Writes the reference to a verified copy, computes its SHA-256 (R2), and — only when that
    reference is not already present — runs ``module.analyze`` on the copy (R1), then ingests
    the resulting Wallet/Transaction entities, FUNDED relationships, and probabilistic findings
    under custody, citing the reference (R4/R8) and auditing the action (R10). A re-run finds
    the reference already stored and short-circuits to a clean no-op with NO live call.

    *module* defaults to the real, env-configured crypto module; tests inject a fake so the
    automated suite never touches the network. The caller owns the commit.
    """
    directory = (
        Path(workdir) if workdir is not None else Path(tempfile.mkdtemp(prefix="qaif-crypto-seed-"))
    )
    directory.mkdir(parents=True, exist_ok=True)
    ref_path = directory / _REFERENCE_FILENAME
    ref_path.write_bytes(_reference_bytes())
    sha256 = sha256_file(ref_path)  # R2: hash the verified copy
    size_bytes = ref_path.stat().st_size

    _ensure_case(session)

    # Idempotency gate: the reference's SHA-256 is the natural key. If it is already stored,
    # the trace was already run and stored — no-op BEFORE any live call (trace once, store once).
    existing = session.scalar(
        select(Evidence).where(Evidence.case_id == DEMO_CASE_ID, Evidence.sha256 == sha256)
    )
    if existing is not None:
        return CryptoTraceSeedResult(
            created=False,
            evidence_id=existing.id,
            sha256=sha256,
            wallets=0,
            transactions=0,
            funded=0,
            findings=0,
            module_result=None,
        )

    # First run: create the reference evidence + its ACQUIRED custody entry (R2/R3), then trace.
    ref_record, _ = _get_or_create_evidence(
        session,
        filename=_REFERENCE_FILENAME,
        evidence_type=_REFERENCE_EVIDENCE_TYPE,
        sha256=sha256,
        size_bytes=size_bytes,
        acquired_at=_ACQUIRED_AT,
        acquired_by=_SEED_ACTOR,
        source_description=_PROVENANCE,
        custody=[(CustodyAction.ACQUIRED, _SEED_ACTOR, _ACQUIRED_AT + timedelta(minutes=10))],
    )

    trace_module: _TraceModule = module if module is not None else build_trace_module()
    view = EvidenceView.from_record(ref_record, ref_path)  # R1: the module reads the COPY
    result = trace_module.analyze(view, directory)

    # Record that the reference was ANALYZED, now that the trace has actually run (R3/R10).
    append_custody_entry(
        session,
        evidence_id=ref_record.id,
        case_id=DEMO_CASE_ID,
        action=CustodyAction.ANALYZED,
        actor=_SEED_ACTOR,
    )

    wallet_rows: dict[str, Entity] = {}
    wallets = transactions = 0
    for entity in result.entities:
        row, created = _get_or_create_contract_entity(session, entity)
        if entity.entity_type is EntityType.WALLET:
            wallet_rows[entity.normalized_value] = row
            wallets += int(created)
        elif entity.entity_type is EntityType.TRANSACTION:
            transactions += int(created)

    funded = 0
    for relationship in result.relationships:
        source_row = wallet_rows.get(relationship.source.normalized_value)
        target_row = wallet_rows.get(relationship.target.normalized_value)
        if source_row is None or target_row is None:
            # Every FUNDED endpoint is a Wallet the module also emitted; a missing one is a
            # broken result, surfaced rather than silently dropped.
            raise RuntimeError(
                "a FUNDED relationship references a wallet absent from the traced entities"
            )
        funded += int(
            _get_or_create_funded(
                session,
                source_id=source_row.id,
                target_id=target_row.id,
                relationship=relationship,
                evidence_id=ref_record.id,
            )
        )

    findings = 0
    used_titles: set[str] = set()
    for index, finding in enumerate(result.findings):
        title = _finding_title(finding, used_titles)
        severity = "medium" if index == 0 else "low"  # seeder-assigned (not a module field)
        findings += int(
            _get_or_create_probabilistic_finding(
                session,
                finding=finding,
                evidence_id=ref_record.id,
                title=title,
                severity=severity,
            )
        )

    record_audit(
        session,
        actor=_SEED_ACTOR,
        action="case.seed.crypto_trace",
        target=f"case:{DEMO_CASE_ID}",
        case_id=DEMO_CASE_ID,
        occurred_at=datetime.now(UTC),
        details=(
            f"live {_CHAIN} funds-flow trace of OFAC wallet {_WALLET} (evidence "
            f"{ref_record.id}) ingested: {wallets} wallet(s), {transactions} transaction(s), "
            f"{funded} FUNDED edge(s), {findings} probabilistic finding(s)"
        ),
    )
    session.flush()

    return CryptoTraceSeedResult(
        created=True,
        evidence_id=ref_record.id,
        sha256=sha256,
        wallets=wallets,
        transactions=transactions,
        funded=funded,
        findings=findings,
        module_result=result,
    )


# ---------------------------------------------------------------------------
# Operator entrypoint + summary.
# ---------------------------------------------------------------------------


def _confidence_by_hop(result: ModuleResult) -> dict[int, float]:
    """A representative confidence per hop distance, read from the traced Wallet entities (R4)."""
    by_hop: dict[int, float] = {}
    for entity in result.entities:
        if entity.entity_type is not EntityType.WALLET or entity.confidence is None:
            continue
        hop = entity.attributes.get("distance_hops")
        if isinstance(hop, int) and hop not in by_hop:
            by_hop[hop] = entity.confidence
    return dict(sorted(by_hop.items()))


def _all_probabilistic(result: ModuleResult) -> bool:
    """True iff EVERY traced entity and relationship carries a confidence (R4)."""
    entities_ok = all(entity.confidence is not None for entity in result.entities)
    rels_ok = all(rel.confidence is not None for rel in result.relationships)
    return entities_ok and rels_ok


def _print_summary(
    result: CryptoTraceSeedResult,
    *,
    graph_delta: tuple[int, int] | None,
    graph_error: str | None,
) -> None:
    """Print the case id + a human-readable summary of the stored trace (operator-facing)."""
    if result.created:
        action = "SEEDED — live trace run and stored this run (INSERT-only, R3-safe)"
    else:
        action = "ALREADY COMPLETE — reference already present (idempotent no-op, no live call)"

    lines = [
        "",
        "=" * 74,
        f"QAIF crypto funds-flow trace {action}",
        "-" * 74,
        f"  case_id        : {DEMO_CASE_ID}",
        f"  wallet (OFAC)  : {_WALLET}",
        f"  reference ev   : id={result.evidence_id}  sha256={result.sha256}",
    ]
    if result.created and result.module_result is not None:
        mr = result.module_result
        emitted_wallets = sum(1 for e in mr.entities if e.entity_type is EntityType.WALLET)
        emitted_txs = sum(1 for e in mr.entities if e.entity_type is EntityType.TRANSACTION)
        by_hop = _confidence_by_hop(mr)
        hop_line = ", ".join(f"hop {h}=~{c:.3f}" for h, c in by_hop.items()) or "n/a"
        tier = (
            "ALL probabilistic w/ confidence" if _all_probabilistic(mr) else "MIXED — INVESTIGATE"
        )
        lines += [
            "-" * 74,
            f"  traced subgraph: {emitted_wallets} wallet(s), {emitted_txs} transaction(s), "
            f"{len(mr.relationships)} FUNDED hop(s), {len(mr.findings)} finding(s)",
            f"  stored (new)   : {result.wallets} wallet(s), {result.transactions} "
            f"transaction(s), {result.funded} FUNDED edge(s), {result.findings} finding(s)",
            f"  tier (R4)      : {tier}",
            f"  confidence/hop : {hop_line}  (decays with hop distance)",
        ]
    if graph_error is not None:
        graph_line = f"NOT projected — {graph_error}"
    elif graph_delta is not None:
        graph_line = (
            f"projected to Neo4j — delta +{graph_delta[0]} node(s), +{graph_delta[1]} edge(s)"
        )
    else:
        graph_line = "not projected"
    lines += [
        "-" * 74,
        f"  graph          : {graph_line}",
        f"  Load in the frontend / API:  case {DEMO_CASE_ID}",
        "=" * 74,
        "",
    ]
    print("\n".join(lines))  # noqa: T201 — this IS the operator-facing output


def main() -> int:
    """Run the live trace, store it, project the graph, and print the operator summary."""
    load_env()  # dev .env for `python -m scripts.seed_crypto_trace` (R7)
    engine = _engine_from_url(_database_url())
    graph_error: str | None = None
    graph_delta: tuple[int, int] | None = None

    # Baseline the Neo4j projection BEFORE the trace so the reported delta is the trace's own
    # contribution. Surfaced-but-non-fatal, exactly as in scripts.seed_case.
    nodes_before: int | None = None
    edges_before: int | None = None
    try:
        nodes_before, edges_before = project_graph()
    except Exception as exc:  # noqa: BLE001 — surfaced below, never silently swallowed
        graph_error = f"{type(exc).__name__}: {exc}"

    try:
        with session_factory(engine)() as session:
            result = seed_crypto_trace(session)
            session.commit()
    finally:
        engine.dispose()

    if graph_error is None and nodes_before is not None and edges_before is not None:
        try:
            nodes_after, edges_after = project_graph()
            graph_delta = (nodes_after - nodes_before, edges_after - edges_before)
        except Exception as exc:  # noqa: BLE001 — surfaced below, never silently swallowed
            graph_error = f"{type(exc).__name__}: {exc}"

    _print_summary(result, graph_delta=graph_delta, graph_error=graph_error)
    return 1 if graph_error is not None else 0


if __name__ == "__main__":
    sys.exit(main())
