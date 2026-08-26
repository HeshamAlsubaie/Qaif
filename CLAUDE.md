# CLAUDE.md — QAIF (National DFIR Intelligence Platform)

> This file is the project constitution. Read it before every task.
> If any instruction in a task conflicts with this file, **stop and ask** — do not silently resolve.

---

## 1. Thesis (never violate)

**One piece of evidence enters from any source, becomes normalized entities and relationships, and joins a single case graph under a single chain of custody.**

Every module is either an **evidence source** or a **correlation engine**. No module owns its own database, its own UI, or its own report.

**Module acceptance test:** its output must be `Entity[] + Relationship[]` conforming to the Plugin Contract. If it cannot express its output that way, it does not belong in this project.

### Real evidence is the default and the requirement

This platform is built to investigate REAL cases with REAL evidence. Every module operates on genuine evidence — real captures, images, logs, and on-chain data — provided by an investigator with lawful authority over it. Producing correct, admissible results on real data is a hard requirement of this project, never optional and never secondary to any test or demo.

The single exception is the redistributable training lab (Prompt 6.4): a staged, synthetic incident with an INVENTED victim. This exception exists ONLY because the lab is shared beyond the investigator's own legal authorization (future cohorts receive it), so it must contain no real victim's data. It is not a preference for synthetic data — it is a distribution constraint on one teaching artifact.

No other part of the platform substitutes synthetic data for real evidence.

---

## 2. Non-negotiable rules

These are forensic-integrity rules, not style preferences. Violating any of them invalidates the platform's legal value.

| # | Rule |
|---|------|
| R1 | **The original evidence file is never opened, executed, parsed, or modified.** All analysis runs on a verified copy. |
| R2 | **SHA-256 is computed on ingest, stored immutably, and re-verified before every analysis run.** Mismatch = hard failure, never a warning. |
| R3 | **Chain of Custody is append-only.** No `UPDATE`, no `DELETE`, ever. Enforced at the database level, not in application code. |
| R4 | **Probabilistic output is physically separated from confirmed evidence** — different table, different API field, different UI section. It is always labelled with a confidence score and its source module. |
| R5 | **The AI agent is read-only at the database privilege level** — a dedicated role with `SELECT` only. Never rely on application logic to enforce this. |
| R6 | **AI output lands in `ai_suggestions`, never in `evidence` or `entities`.** It enters a report only after explicit human approval, recorded with the approver's identity. |
| R7 | **No secret in code, ever.** No API key, password, token, or connection string in any source file, test, or fixture. `.env` for dev, secret manager for runtime. |
| R8 | **All timestamps are normalized to UTC at ingest time, not at display time.** Store the original timezone in a separate field for provenance. |
| R9 | **Every external lookup (VirusTotal, blockchain explorers, etc.) is logged and consent-gated.** Sample *upload* is disabled by default and requires explicit per-case confirmation (OPSEC leak prevention). |
| R10 | **Every state-changing action writes an audit log entry**: who, what, when, on which case, with which evidence. |

---

## 3. Architecture — five layers, strict downward dependency

```
Layer 5  AI Shadow Agent      read-only, advisory, removable
Layer 4  Correlation          graph + timeline + attribution
Layer 3  Analysis             7 engines, entity/relationship output
Layer 2  Evidence Core        hash + WORM + chain of custody
Layer 1  Ingestion            7 connectors, raw -> structured
```

**A layer may import from layers below it. Never from above. Never sideways between modules in the same layer.**

Test of Layer 5's correctness: deleting the entire AI module must leave the platform fully functional.

---

## 4. Plugin Contract (the single most important interface)

Every ingestion and analysis module implements exactly this:

```python
class ForensicModule(Protocol):
    module_id: str            # e.g. "network.zeek"
    module_version: str
    output_type: Literal["confirmed", "probabilistic"]

    def supports(self, evidence: Evidence) -> bool: ...

    def analyze(self, evidence: Evidence, workdir: Path) -> ModuleResult: ...
```

```python
@dataclass(frozen=True)
class ModuleResult:
    entities: list[Entity]
    relationships: list[Relationship]
    findings: list[Finding]          # human-readable, each cites evidence_id
    artifacts: list[Artifact]        # derived files, hashed and stored
    errors: list[ModuleError]
```

**Rules for module authors:**
- `analyze()` receives a path to a **verified copy** in `workdir`. It must never touch the original.
- Modules never write to the database directly. They return results; the core persists them.
- Modules never call each other. Correlation happens in Layer 4 only.
- A module that produces `probabilistic` output must set a `confidence: float` on every entity and relationship it emits.

---

## 5. Canonical entity types

`IP` · `Domain` · `URL` · `FileHash` · `WebResource` · `Wallet` · `Transaction` · `EmailAddress` · `EmailMessage` · `PhoneNumber` · `Account` · `Identity` · `AccessKey` · `OAuthApp` · `SessionToken` · `CloudResource` · `Device` · `Process` · `Mutex` · `RegistryKey` · `Alias` · `OnionAddress` · `LeakedCredential` · `VictimOrg` · `ThreatActor` · `Campaign` · `MitreTechnique` · `MalwareFamily`

Adding a new entity type requires updating the shared schema — never invent local types inside a module.

---

## 6. Stack

| Concern | Choice |
|---|---|
| API | Python 3.12, FastAPI, Pydantic v2 |
| Heavy extraction | Go (PCAP, large files) — only where Python is measurably too slow |
| Relational store | PostgreSQL 16 |
| Graph | Neo4j 5 |
| Object store | MinIO, object-lock (WORM) enabled |
| Frontend | React + TypeScript + Vite |
| Graph UI | Cytoscape.js |
| Deployment | Docker Compose |
| Auth | JWT + RBAC + MFA |
| Task queue | Celery + Redis |

---

## 7. Code standards

- **Type hints everywhere.** `mypy --strict` must pass.
- **Formatting:** `ruff format`; **linting:** `ruff check`.
- **Tests:** `pytest`. Every module ships with tests. Every R-rule above has a test that proves it holds.
- **No bare `except:`.** Forensic failures must surface, never be swallowed.
- **Migrations:** Alembic. No schema change without a migration.
- **Commits:** Conventional Commits.
- **Docstrings** on every public function: what it does, what it assumes, what it does not guarantee.

---

## 8. Repository layout

```
qaif/
├── CLAUDE.md
├── docker-compose.yml
├── .env.example                 # names only, never values
├── core/
│   ├── contracts/               # Plugin Contract, Entity, Relationship
│   ├── evidence/                # hashing, WORM, chain of custody
│   ├── cases/
│   ├── audit/
│   └── db/                      # models, migrations
├── modules/
│   ├── ingestion/               # network, memory, sandbox, cti, cloud, email, darkweb
│   └── analysis/                # ioc, crypto, mixer, contract, classifier, osint
├── correlation/                 # graph, timeline, attribution, campaign
├── agent/                       # AI shadow agent (read-only)
├── api/
├── frontend/
├── datasets/
├── labs/                        # ransomware lab scenario
├── docs/
└── tests/
```

---

## 10. Environments

Development: macOS, Apple Silicon (M4), 16 GB RAM. Everything must build and
run on arm64.

Deployment target: Windows + Docker Desktop.

Rules:
- Every image in docker-compose.yml must have an arm64 build or a documented
  arm64-compatible alternative. Never rely on x86 emulation for a service in
  the default compose profile.
- No host-path assumptions. No hardcoded POSIX paths, no shell commands that
  assume bash. Paths go through pathlib.
- Line endings: enforce LF via .gitattributes — the Windows target will
  otherwise corrupt shell scripts and test fixtures.
- Compose profiles: `core` (postgres, redis, minio, api) must run comfortably
  in 16 GB. `full` adds neo4j and workers. Default to `core` locally.
- CAPEv2 (unit 52) requires x86 virtualization and CANNOT run on the dev
  machine. The sandbox connector is developed against a mocked API, with the
  real endpoint configurable to a remote host. Document this constraint
  explicitly — do not silently substitute a hosted service.

---

## 11. How to work on this project

1. **One module per task.** Do not start a second module before the current one has tests and is integrated.
2. **Read the contract first.** Before writing any module, re-read `core/contracts/`.
3. **When a requirement is ambiguous, ask.** Do not guess forensic semantics — a wrong guess here is a legal defect, not a bug.
4. **Never weaken a rule in section 2 to make a test pass.** Fix the code, not the rule.
5. **Report honestly.** If something is stubbed, incomplete, or unverified, say so explicitly in the summary — do not describe a stub as working.
