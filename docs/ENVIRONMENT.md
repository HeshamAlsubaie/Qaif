# QAIF — Environment & Build Constraints

This document records the non-obvious environment decisions for QAIF. It
elaborates on CLAUDE.md §10 and is the reference for anyone touching Docker,
CI, or the sandbox connector.

## 1. arm64 development constraint

- **Dev host:** macOS, Apple Silicon (M4), 16 GB RAM. Everything must build and
  run **arm64-native**.
- **Deploy target:** Windows + Docker Desktop (WSL2 / linux/amd64).

What this **forbids**:

- No image that lacks an arm64 build (or a documented arm64-compatible
  alternative) in the default (`core`) compose profile.
- **No x86 emulation** for any `core` service. We never set `platform:
  linux/amd64` to force emulation locally — each host pulls its native arch.
- No `apt`/`KVM`/host-specific setup baked into application code.
- No hardcoded POSIX paths and no shell commands that assume bash; paths go
  through `pathlib`, temp files through `tempfile`.

**arm64-native vs. multi-arch are not in tension.** The images we use publish
*both* `linux/arm64` and `linux/amd64` manifests: arm64 keeps local development
off emulation, amd64 serves the Windows target. Where an image ever offers only
one architecture, that must be called out explicitly rather than resolved
silently. Verified images (via `docker manifest inspect`, 2026-08-22):

| Image | arm64 | amd64 |
|---|---|---|
| postgres:16 | ✅ | ✅ |
| redis:7 | ✅ | ✅ |
| minio/minio:latest | ✅ | ✅ |
| python:3.12-slim-bookworm (api/worker placeholder) | ✅ | ✅ |
| neo4j:5 | ✅ | ✅ |

## 2. CAPEv2 (unit 52) limitation

- CAPEv2 — the malware sandbox behind **unit 52** — requires **x86
  virtualization** and **cannot run on the arm64 dev machine**.
- The sandbox connector is therefore developed against a **mocked API**, with
  the real endpoint **configurable to a remote x86 host** (`CAPE_API_URL`,
  `CAPE_MODE`).
- **We do not substitute a hosted analysis service.** Doing so would send
  potentially sensitive samples off-box, which conflicts with the offline-mode
  requirement for sensitive cases (rule **R9**: external lookups are
  consent-gated and sample *upload* is off by default to prevent OPSEC leaks).
- CAPE remains a **swappable backend behind the same connector interface** —
  mock locally, remote real host in deployment.

## 3. Compose profile split and reasoning

The 16 GB dev machine cannot comfortably run the full stack at once, so
services are split into profiles (CLAUDE.md §10):

| Profile | Services | Purpose |
|---|---|---|
| `core` (default) | postgres, redis, minio, api | Everyday development; fits comfortably in 16 GB. |
| `full` | core **+** neo4j + celery worker(s) | Graph correlation and async task work; heavier RAM. |

Reasoning:

- **neo4j is the memory hog.** A JVM heap plus page cache easily consumes
  1–2 GB; keeping it out of the default profile keeps daily work light. In the
  `full` profile its memory is explicitly bounded (heap + pagecache via env, and
  a hard container cap — see `docker-compose.yml`).
- **Celery workers** are only needed when exercising async pipelines; they add
  process weight with no benefit to most day-to-day API/DB work.
- Default local usage is therefore `core`. Bring up `full` only when working on
  correlation or background tasks.

## 4. Python

- Python **3.12** via **pyenv** (`.python-version` → 3.12.11). **Never** the
  system Python (this host ships 3.14 — do not use it).
- `make install` creates `.venv` from the pyenv 3.12 interpreter.

## 5. Image pinning (tags + digests)

Reproducibility here is a **legal requirement**, not hardening: a forensic
report must be able to state the exact tool versions used. A mutable tag
(`:latest`, or even a moving `:16`) makes a report irreproducible, so every
image is pinned by **both** a specific tag **and** its digest.

The digests below are **index (manifest-list) digests**, not per-architecture
digests, so multi-arch resolution is preserved: the arm64 dev host and the
amd64 Windows target each pull their native image from the same pinned digest.

| Image | Tag | Version | Index digest |
|---|---|---|---|
| postgres | `16` | 16.15 | `sha256:e17e86066e5ef83e0952a9347f5c792b7ece00972e2aa787a6986f471b3dd3d5` |
| redis | `7` | 7.4.11 | `sha256:91d0f7e8c748ec7a4c2b4fb2c4f84edab794dd91d01e095e38dc906db9d684ab` |
| minio | `RELEASE.2025-09-07T16-13-09Z` | — | `sha256:14cea493d9a34af32f524e538b8346cf79f3321eff8e708c1e2960462bd8936e` |
| neo4j | `5` | 5.26.29-community | `sha256:89d577f2e49606de76441eca8cf7a0fe88e594cbaac4d2a3d86c6e59676e2b1e` |
| python (api/worker placeholder) | `3.12-slim-bookworm` | 3.12.14 | `sha256:a116514e19457bcb7af7efe9c3dd0b9b71e85b317694e7882a1c52aa15a78134` |
| zeek (ingestion.network tool) | `7.0.10` | 7.0.10 | `sha256:7536d65893e2da883523f930abcab4e4ba7f9f1c3d9a9dce4c8345078c1388dd` |
| suricata — `jasonish/suricata` (ingestion.network tool) | `7.0` | 7.0.x (7.0.17 observed) | `sha256:512d16c29c2b7749be672eb2c21ca4b287c6d03f0a36c804241b7aad0be06972` |
| misp-core — `ghcr.io/misp/misp-docker/misp-core` (ingestion.cti source, full profile) | `latest` | — | `sha256:0eaa4e423d5cd965b7b76aa5665e81d5c05a35bc46a4ffec2ca52e0cfe627e86` |

Verified arm64 + amd64 via `docker manifest inspect` / `docker buildx imagetools
inspect` on 2026-08-22 (Zeek/Suricata added 2026-08-23).

**Zeek and Suricata are tool images, not compose services.** They are invoked
one-shot by `modules.ingestion.network` (never installed on the arm64/macOS dev
host, which has no apt — §1/§10), pinned in `modules/ingestion/network/config.py`.
Both publish linux/arm64 + linux/amd64, so they resolve arm64-native by index
digest with no `--platform` and no emulation. The `jasonish/suricata` image is the
OISF-maintained Suricata Docker image (maintainer Jason Ish); the `7.0` tag is a
moving pointer within the 7.0 LTS line, so the digest above is what pins it.

**Digests must be refreshed deliberately, never silently.** Bumping a tag or
digest changes the tool versions a case was analysed with. Any change here is a
reviewed, intentional act (its own commit, with justification) — never an
incidental `docker pull` or an unpinned `:latest` creeping back in.

## 6. WORM bucket provisioning

MinIO **object-lock can only be enabled at bucket creation time**, and it
**requires versioning**. A bucket created without object-lock **can never be
converted** to a locked bucket afterwards.

Whoever implements storage provisioning **must create the evidence bucket with
object-lock enabled from the start** (`mc mb --with-lock`, or the SDK
equivalent). This is the **foundation of R2** (immutable, re-verifiable hashes /
WORM evidence) and **cannot be retrofitted** — a bucket that was created wrong
must be recreated, and any evidence already written to it is on non-WORM
storage.

This skeleton provides the MinIO **server** and a persistent named volume only.
It deliberately does **not** provision any bucket — that is the next session.

## 7. Python package layout decision (do not re-litigate)

The repository uses **flat top-level packages** exactly as listed in
CLAUDE.md §8 — `core/`, `modules/`, `correlation/`, `agent/`, `api/` — directly
under the repo root. There is **no nested `qaif/` package directory**. The name
`qaif` is the **distribution/project name only** (see `pyproject.toml`
`[project] name`).

Consequence: importable packages are `core`, `modules`, `correlation`, `agent`,
`api` (e.g. `from core.contracts import ...`). **`import qaif` does not and will
not work.** Every path in the build playbook, the `pyproject.toml` package list,
the mypy/pytest/coverage targets, and the container working directories depends
on this. Do not introduce a `qaif/` package dir later without updating all of
them.

## 8. Sandbox / CAPEv2 (unit 52) — terminology note

The term **"unit 52"** originates in the project handoff document, **not** the
constitution (`CLAUDE.md`). The CAPEv2 ↔ unit-52 mapping is recorded **here
only** (see §2 above). Do not add "unit 52" to `CLAUDE.md`.

## 9. Secret-scan allowlisting

`detect-secrets` runs as a pre-commit hook and enforces **R7** (no secret in
code, ever). A `# pragma: allowlist secret` comment suppresses a finding — and a
silently suppressed string is a **hole in R7**, so allowlisting is governed by
these rules:

- **Every `# pragma: allowlist secret` must sit on a line whose comment also
  names what the value is and why it is not a secret.** A bare pragma is not
  acceptable — the reviewer must be able to see the justification inline,
  without leaving the file.
- **Allowlisting is only permitted for public test vectors and documented
  example values** — a spec-published address, a canonical RFC example, a
  fixture with no live counterpart. It is **never** permitted for anything that
  could be a live credential (API key, password, token, connection string, real
  wallet). Those do not belong in the repository at all (R7); allowlisting them
  would defeat the hook, not satisfy it.
- Prefer **not** allowlisting: if a fixture can be shortened, split, or moved
  out of high-entropy form without losing test value, do that instead.

### Current allowlisted occurrences

| File | Line context | Value | Why it is not a secret |
|---|---|---|---|
| `tests/test_contracts_normalization.py` | `IDEMPOTENT_CASES` — wallet normalization is idempotent | `1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN2` | Public example Bitcoin (base58) address; used to prove non-EVM wallets are preserved verbatim. No private key, no live account. |
| `tests/test_contracts_normalization.py` | `test_non_evm_wallet_preserved_verbatim` | `1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN2` | Same public example address, asserting the normalizer leaves case-sensitive base58 wallets untouched. |
| `core/evidence/config.py` | `_ACCESS_KEY` / `_SECRET_KEY` constants | `"MINIO_ACCESS_KEY"` / `"MINIO_SECRET_KEY"` | The env-var *names* the config reads, not credentials — the "Secret Keyword" detector fires on the `SECRET_KEY` identifier. The actual values only ever live in the environment (R7). |
| `tests/test_ioc_module.py` | `_MD5`/`_SHA1`/`_SHA256` IOC test vectors | empty-input `d41d8cd9…`, `da39a3ee…`, `e3b0c442…` | The published digests of the empty input — universal public constants used to exercise MD5/SHA1/SHA256 extraction. Not credentials. |
| `tests/test_ioc_module.py` | `_EVM` IOC test vector | `0x52908400…4169EE7` | The EIP-55 specification's own example checksummed Ethereum address; used to prove EVM-address extraction + checksum normalization. No private key. |
| `tests/test_ioc_module.py` | `_BTC` IOC test vector | `1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN2` | Public example Bitcoin address (same one §5's normalization tests use); proves base58 wallet extraction. No private key. |

The Bitcoin entries trip the "Base64 High Entropy String" detector because
base58 is high-entropy; the config entries trip the "Secret Keyword" detector on
the variable name. None is a credential. Any future entry in this table must
satisfy the rules above.

## 10. Evidence timezone fields: two distinct meanings

The `evidence` table (`core/db/models.py`) carries **two** timezone columns.
They are **not interchangeable** — populating one with the other's value
produces a case timeline that is wrong in a way **no test will catch**, because
each value is individually well-formed. Treat them as separate facts:

| Column | Meaning | Nullable? |
|---|---|---|
| `acquired_at_original_tz` | **R8 provenance for `acquired_at`**: the timezone the *acquisition* timestamp carried as ingested, before normalization to UTC. It travels with the timestamp, so it is always known. | NOT NULL |
| `original_timezone` | The **source system's own clock zone** — the device, host, or log source the evidence originated from (e.g. the local zone of a disk image or a server's syslog). Describes the evidence's *internal* clock, not the acquisition event. | Nullable — frequently unknown at acquisition |

Concretely: an analyst in Riyadh (`+03:00`) acquires a log file exported from a
server whose clock runs in `UTC`. Then `acquired_at_original_tz` is `+03:00`
(when the acquisition was recorded) and `original_timezone` is `UTC` (the zone
the log's own line timestamps are in). Correlating the log's internal
timestamps against the acquisition zone — or vice versa — shifts events by three
hours and corrupts the timeline. Populate each from its own source; leave
`original_timezone` NULL when the source clock zone is genuinely unknown rather
than guessing it from the acquisition zone.

## 11. Database roles: migration vs. runtime vs. agent

The platform connects to PostgreSQL under **three distinct roles**, never merged.
Collapsing them defeats R5: the AI agent's read-only restriction only proves
something if the *running system* genuinely connects as a restricted role. If the
application connected as the owner, adding a SELECT-only agent role later would
prove nothing about what the running system can do.

| Role | Env var | Used by | Privileges |
|---|---|---|---|
| **owner** (`POSTGRES_USER`, e.g. `qaif`) | `DATABASE_URL` | **Migrations only** (Alembic). Also the schema owner. | Superuser/owner: full DDL. The append-only trigger still fires for it (it is a universal control), but it can run `ALTER TABLE`. Nothing at runtime should use this connection. |
| **application** (`qaif_app`) | `APP_DATABASE_URL` | The **running platform** — ingestion, the evidence store, every ordinary read/write. | Full DML (SELECT/INSERT/UPDATE/DELETE) on non-append-only tables; **SELECT + INSERT only** on `chain_of_custody` and `audit_log` (UPDATE/DELETE/TRUNCATE revoked, R3); USAGE on sequences. |
| **agent** (`qaif_agent`) | `AGENT_DATABASE_URL` | The **AI shadow agent** (Layer 5). *Created at Prompt 5.1 — not yet present.* | **SELECT only**, on everything (R5). No INSERT/UPDATE/DELETE anywhere. |

**Where privileges vs. credentials live.** Migrations `0004`/`0005` manage the
`qaif_app` role's *privileges* (create role, grants, revokes) — privilege
management is reproducible schema state and belongs in migrations. The role's
**LOGIN capability and password are never in a migration** (a password is a
secret, R7). Deployment provisions the login out of band from the secret manager:

```sql
ALTER ROLE qaif_app WITH LOGIN PASSWORD '<from secret manager>';
```

The test suite does the same from the env-supplied dev password (see the
`app_engine` fixture in `tests/conftest.py`), so tests connect as `qaif_app` for
real rather than via `SET ROLE`. From Phase 2 on, the application session factory
is bound to `qaif_app`, so every ingest/storage test exercises the real,
least-privilege runtime role — a module that quietly needs more access than it
should fails immediately, not at deployment.

**Adding a table.** A new *non-append-only* table must add its own
`GRANT SELECT, INSERT, UPDATE, DELETE ... TO qaif_app` in the migration that
creates it. Grants are made per-table on an explicit allowlist, never
`ON ALL TABLES`, so a blanket grant can never silently hand the append-only
tables back their mutation rights. A new *append-only* table follows
`chain_of_custody`/`audit_log`: trigger + `SELECT, INSERT` only.

## 12. `URL` entity type — §5 schema change (Prompt 2.1)

`URL` was added to the canonical entity types in **CLAUDE.md §5** (and
`core.contracts.EntityType`) during **Prompt 2.1**, when the IOC module needed to
emit URLs as first-class indicators and §5 had no type for them. The alternative
— burying the URL in an attribute on its host — would have made URLs
unqueryable in the graph, so the type was added rather than worked around.

Correlation on host is preserved: a URL entity is emitted **and** its host is
still emitted separately as a `Domain` (or `IP`) entity, normalized identically,
so a URL and a bare host join on the same host node. The URL's own
`normalized_value` lowercases scheme and host (reusing the domain/IP normalizer)
and drops the default port, so `http://Example.COM/a` and `example.com` share a
host key.

Process note: this is a **constitution change**. Per §11, CLAUDE.md is amended
only on explicit instruction in the task prompt; a task that appears to require
one stops and asks. This entry records the change after the fact — it does not
license future in-session edits to CLAUDE.md.

## 12a. Contract changes for the darkweb module (Prompt 2.7)

Changes made while building `ingestion.darkweb` (the first **probabilistic**
module):

- **`VictimOrg` added to §5** (CLAUDE.md + `core.contracts.EntityType`) during
  **Prompt 2.7**. A ransomware leak claim names a victim organization; §5 had no
  org type, and the victim is the natural pivot for "which cases involve victim X"
  and for correlating the same victim across sources. The change is correct and
  stays. **Process note (important):** like the `URL` addition in §12, this was a
  constitution change that should have been left for an explicit prompt
  instruction — it was decided in-session and does **not** license future
  in-session CLAUDE.md edits. Per §11, CLAUDE.md is amended only when the task
  prompt explicitly says so; a task that appears to need a §5 change stops and
  asks, and the edit waits for that instruction.

- **`confidence` added to `core.contracts.Finding`** (a contracts-code change, not
  a CLAUDE.md change). A probabilistic finding is destined for the
  `probabilistic_findings` table, whose `confidence` column is NOT NULL, but the
  `Finding` model had no confidence field — so a probabilistic module could not
  convey it. The field is now symmetric with `Entity.confidence`: **required** for
  probabilistic findings, **forbidden** for confirmed ones (R4). Implied by
  requirement 6 ("everything this module emits carries a confidence score"), the
  same way `Artifact.attributes` was implied by the network module's requirement 5.

- **`CLAIMED` added to `core.contracts.RelationshipType`** (a contracts-code change;
  the relationship enum is not part of CLAUDE.md's canonical lists). A ransomware
  group listing a victim on its leak site is a self-reported *claim*, running
  group→victim, not proven attribution. `ATTRIBUTED_TO` is reserved for Prompt
  4.3's scored attribution of *observed* activity to an actor; spending it on an
  unverified leak-site listing (and in the reverse direction) would let 4.3 read
  claims as attribution signal. The darkweb module therefore emits
  `Alias(group) → CLAIMED → VictimOrg` with a probabilistic confidence — a claim
  is still just a claim.

## 13. WORM orphan objects

Evidence objects are content-addressed (keyed by SHA-256) and written to the
object-lock bucket **before** the ingest database transaction commits. If that
transaction then rolls back — for example a failed chain-of-custody write — the
evidence row does not persist, but the object already written to the WORM bucket
**remains**. This is by design, not a leak:

- The object is **unreferenced**: no evidence row points at it, so it never
  enters a case or an analysis.
- It is **reused on retry**: because the key is the content hash, re-ingesting
  the same bytes finds the existing object and does not write a duplicate. The
  orphan simply becomes the referenced object once ingestion succeeds.
- It **cannot be deleted** under COMPLIANCE object-lock until its retention
  expires — not by the application, not by an administrator, not by root. That
  is the WORM guarantee working as intended; attempting to "clean up" orphans
  would require exactly the delete capability R2 exists to forbid.

Do not add orphan-cleanup logic. A bounded number of unreferenced,
content-addressed objects is the expected cost of never being able to delete
evidence.

## 14. Tool behaviour findings

Findings about how external tools *actually* behave, as opposed to how their
documentation or defaults suggest they behave. These are forensic findings, not
build notes: each is the kind of defect that produces a **missed correlation**
rather than a crash, and a missed correlation is invisible — nothing errors, the
investigator simply never sees the link.

### Zeek `hash-all-files` omits SHA-256

**Finding.** Zeek 7.0.10's bundled `policy/frameworks/files/hash-all-files.zeek`
enables the **MD5 and SHA1 file analyzers only — not SHA-256** (verified by
reading the script inside the pinned image: it calls `Files::add_analyzer` for
`ANALYZER_MD5` and `ANALYZER_SHA1` and nothing else). A module that loads that
policy and trusts it receives files.log records with no `sha256` field.

**Why it matters.** Entity normalization and cross-source correlation in the
Evidence Map are keyed on **SHA-256** (`FileHash` normalizes to lowercase hex and
the graph joins on it). A file hashed only as MD5/SHA1 therefore **cannot join**
the same node as the identical sample reported by the sandbox, CTI, or darkweb
connectors — the PCAP-to-sample-to-family link silently never forms. Nothing
fails; the correlation is simply absent.

**The fix.** `modules/ingestion/network/zeek_scripts/hash-files.zeek` registers
the SHA-256 analyzer explicitly (alongside MD5 and SHA1) and is loaded **in place
of** the bundled policy. The network module's Zeek invocation loads this script,
so files.log always carries `sha256`.

**The general rule this establishes.** *Verify a tool's actual output against a
known-value assertion before trusting its defaults.* An integration test for an
external engine must compare against an **independently computed** value — here,
the network integration test asserts the emitted `FileHash` equals
`sha256(FILE_CONTENT)` computed in Python from the bytes served in the sample
PCAP. It must **never** assert against a fixture written from the same assumption
as the parser: that only confirms the code agrees with itself, and would have
happily passed while every real SHA-256 went missing.

### CTI source clients are UNVERIFIED against a live server

**Finding.** `modules/ingestion/cti` was built and tested entirely against
**mocked** sources returning fixture STIX 2.1 bundles. The real client call
shapes have **never been exercised against a live server**:

- `MispSource.query` calls PyMISP `misp.search(controller="attributes",
  value=..., return_format="stix2", pythonify=False)` and assumes the return is a
  STIX 2.1 bundle dict.
- `OpenCtiSource.query` calls pycti `stix_cyber_observable.read(...)` then
  `stix2.export_entity(...)` and assumes a bundle dict comes back.

Both are marked `# pragma: no cover`. The mocked path proves the *mapping and the
INGEST/ENRICHMENT boundary* are correct; it proves **nothing** about whether these
library calls return what the code expects. PyMISP's `return_format`/`pythonify`
behaviour and pycti's export shape are exactly the kind of default that can differ
from the docs (see the Zeek finding above).

**Rule.** The real-MISP integration test (`test_integration_real_misp`, behind the
`integration` marker) must be run against a live MISP — and OpenCTI against a live
OpenCTI — and the returned bundles asserted, **before Prompt 6.5's rule-to-test
mapping is considered complete**. Until then, treat the live CTI path as
unverified: the fusion logic is trustworthy, the transport to real sources is not.

### ransomware.live — the REST API is Cloudflare-gated; use the static mirror (Prompt 2.5 → 3.x, RE-VERIFIED live)

**Finding (verified live 2026-08-26, and this time reproducible).** The darkweb
module was wired to `api.ransomware.live` (the v2 REST API). It retrieved **zero
data**, because that host is behind Cloudflare bot protection:

- `api.ransomware.live` (**both** the v1 `/api` and the v2 `/v2/*` REST paths)
  answers any non-browser client with **HTTP 202 + a JavaScript challenge**, never
  JSON. A plain `urllib`/`requests` connector cannot solve the JS challenge, so it
  gets a challenge page (or a 202/40x), not victim records — a *silent zero-data*
  failure, not a crash. An earlier note here read this as a "404 from their nginx";
  the accurate diagnosis is Cloudflare gating of the API host.
- The static mirror **`https://data.ransomware.live`** (nginx, keyless, CORS-open,
  **no Cloudflare**) is un-gated and is the **forensically correct source**: stable
  JSON dumps, hashable and citable. The files used are `/groups.json` (group
  records) and `/victims.json` (31k+ victim claims; filter/sort by `discovered`).
  **`/recentvictims.json` is NOT usable — it 302-redirects to the website, not JSON.**

**The fix.** `DarkwebConfig` now defaults `feed_base_url` to
`https://data.ransomware.live` and the allowlist to exactly `{data.ransomware.live}`
— `api.ransomware.live` is kept **out of the active path and out of the allowlist**,
so the egress cannot even reach the gated host. The module reads `/groups.json` and
`/victims.json` and filters client-side.

**The real field names differ from BOTH the v1 and v2 published docs.** The docs
(and the earlier implementation) used `victim` / `group` / `attackdate` /
`press` / `updates` / `infostealer`. The **live** mirror record is instead:

- victims: `post_title` (→ VictimOrg), `group_name` (→ Alias), `discovered` and
  `published` (two *distinct* ISO-8601-with-offset timestamps — observed vs.
  attacker-claimed publish), `country`, `activity` (sector), `post_url` / `website`
  (provenance), `extrainfos` (metadata; counts only if present), `description`.
- groups: `name` (→ Alias), `locations[].fqdn` (→ OnionAddress), `type.raas`,
  `_victim_count`, `date`, `description`.

This reinforces the standing rule: **verify an external source's real response with
a live call before trusting its documentation** — the docs were wrong three ways
(wrong host reachability, wrong field names, wrong "recentvictims" endpoint). The
integration test `test_integration_real_ransomware_live_mirror` now makes a **real,
read-only** call to `data.ransomware.live/groups.json`, asserts HTTP 200, and
asserts a real record parses to the expected group/onion shape.

**R9 note — the `description` field is opaque claim text, never mined.** The live
`description` carries the attacker's verbatim claim and frequently itemizes stolen
victim PII (passports, driver's licences, financials, credit cards). The connector
records **that a claim was made** and copies the text into a Finding *only*; it
**never** runs a regex over it, never extracts an email/card/ID, and never emits any
PII entity (EmailAddress, AccessKey, LeakedCredential-with-content, Identity, …)
from it — proven by
`test_description_is_finding_text_only_and_yields_no_pii_entities`. The `extrainfos`
block is likewise reduced to **integer counts only** (`feeds._counts_only`) so no
compromised record can reach an entity, the database, or storage — proven by
`test_extrainfos_counts_only_never_content`.

**Provenance note — the source is a bulk MUTABLE dump, not a queryable API.** The
mirror serves one flat, continuously-updated JSON file (`victims.json`, ~21 MB,
31k+ records and growing) that the module fetches whole and filters client-side —
there is no server-side query and no stable per-query response. **Two fetches of
the same "query" return different bytes**, because the corpus grows between them;
the file is not a fixed artifact and must never be treated as one (do not hash the
file and expect it to re-fetch identically, and do not cite "the file" as the
evidence). The evidence is the **specific record**, not the dump: the correlation
layer (Phase 4) must pin a darkweb claim to its record identity —
`group_name` + `post_title` + `discovered` — together with the **fetch timestamp**,
and must not rely on the source file being stable or re-fetchable byte-for-byte.
Per-claim record identity is what is durable here; the containing file is not.

### Etherscan V1 API is deprecated — V2 requires an explicit `chainid` (Prompt 3.1)

**Finding.** Etherscan's legacy **V1** endpoint (`https://api.etherscan.io/api`)
is deprecated. A current free API key is issued for the **V2** API
(`https://api.etherscan.io/v2/api`), which requires an explicit **`chainid`**
parameter on every request (`chainid=1` = Ethereum mainnet) and unifies all
supported EVM chains behind that one endpoint. A backend written against V1
receives **errors, not data** — and because the crypto module treats a
data-source error as a hard failure, **every EVM trace would fail** rather than
silently return a wrong result. (For a free key this is a loud failure, not a
missed correlation — but a V1 backend that happened to still resolve would return
nothing useful.)

**The fix.** `modules/analysis/crypto/evm.py` targets **Etherscan V2** with an
explicit `chainid`: the default endpoint is `…/v2/api`, `CryptoTraceConfig`
carries `evm_chainid` (default `1`), and both the `txlist` and the
`eth_getTransactionByHash` proxy requests include `chainid`. Unit tests assert the
emitted URL carries `chainid=1` and `/v2/api` so a silent regression to V1 fails
the suite.

**Verification status — verified live (2026-08-26).** The V2 EVM path **was run
against the real Etherscan endpoint** and passed. Once `ETHERSCAN_API_KEY` was
added to `.env`, the marked integration test (`test_integration_real_evm_shallow`,
`tests/test_crypto_module.py`) went from **skipping** (no key) to **passing** — so
prior to this run the EVM path was proven only against mocked responses and had
**never** been confirmed live; it now has. A depth-1 forward trace seeded from the
public Ethereum Foundation donation address
(`0xde0B295669a9FD93d5F28D9Ec85E40f4cB697BAE`, a documented public reference, not
case data) hit
`https://api.etherscan.io/v2/api?chainid=1&module=account&action=txlist&…` and
parsed **1000 real transactions** into `Wallet`/`Transaction` entities carrying
real txids as `evidence_id` (sample txid
`0x9c81f44c29ff0226f835cd0a8a2f2a7eca6db52a711f8211b566fd15d3e0e8d4`, block time
2015-08-08). So the V2 URL shape (endpoint, `chainid=1`, `txlist` response shape)
matches the live schema, not a guessed one — **no code change was required**; the
V2+`chainid` implementation was already correct. The contract-creation edge case
(empty `to`) parsed correctly as a `None` output, confirming that guard against
live data.

**The general rule this reinforces.** *An external API's real, current contract is
verified against a live call before it is trusted — never assumed from prior
knowledge of the API.* Prior knowledge of "the Etherscan API" is exactly what
would have produced a V1 backend that no longer works.

### Bitcoin explorer adapters — Blockchain.com vs Blockstream shape delta (Prompt 3.1)

**Verified live (2026-08-26).** The Bitcoin path **was run against the real
explorers** and passed: a depth-1 forward trace seeded from the public 2010
"10,000 BTC pizza" transaction
(`a1075db55d416d3ca199f55b6084e2115b9345e16c5cf302fc80e9d5fbf5d48d`, a documented
historical reference, not case data) parsed the live response into 3 `Wallet`
entities, 2 `Transaction` entities, and 2 `FUNDED` edges carrying real txids as
`evidence_id`. So the adapter's field mapping matches the live schema, not a
guessed one.

**Adapter delta (design note).** Bitcoin is read behind a single
`WalletDataSource` seam with **two structurally different backends** normalized to
one `NormalizedTx` shape:

- **Blockchain.com** (`rawaddr`/`rawtx`): inputs under `inputs[].prev_out.{addr,
  value}`, outputs under `out[].{addr, value}`, block time under `time`, txid under
  `hash`; satoshi integers.
- **Blockstream Esplora** (`/address/{a}/txs`, `/tx/{txid}`): inputs under
  `vin[].prevout.{scriptpubkey_address, value}`, outputs under
  `vout[].{scriptpubkey_address, value}`, block time under `status.block_time`,
  txid under `txid`; also satoshis.

`FallbackBitcoinSource` tries the primary and transparently switches to the other
backend on a rate-limit or error, **recording each switch** (`fallback_events`) so
the module can surface which hops were resolved by the fallback rather than the
primary — a provenance detail, never silent. This adapter design is module-local
code, not a contract change, and does not touch CLAUDE.md. **The primary/fallback
roles were inverted on 2026-08-26 — see the finding below.**

### Bitcoin source priority inverted — Blockstream primary, Blockchain.com fallback (Prompt 3.2 follow-up)

**Decision (2026-08-26).** The two Bitcoin backends had their roles swapped:
**Blockstream Esplora is now the primary**, **Blockchain.com the fallback**. The
adapter interface and the fallback mechanism are unchanged — only the order in
`CryptoTraceModule._build_bitcoin_source` and the two default endpoint constants in
`config.py` were reversed. The principle: **forensic reliability follows what makes
a successful verified call, not what carries a key.** A working keyless primary
beats a keyed one that cannot be relied on; the Blockchain.com key is retained in
the fallback slot, unused until that backend is dependable.

**What live testing actually showed (the reason, recorded accurately).** The
original premise for the swap was "Blockchain.com 404s." Live calls on 2026-08-26
did **not** reproduce a 404 on the endpoint the code uses, and the true picture is
worth recording so the next person does not chase a phantom 404:

- **Blockchain.com as wired** (`https://blockchain.info/rawaddr/{addr}?format=json`,
  the `config.py` default) returns **HTTP 200** with valid JSON — *both* with and
  without the API key. Its real failure mode is **aggressive rate-limiting**:
  measured live, calls 1–2 returned `200` and calls 3–5 returned **`429`**. A
  multi-hop trace makes many sequential calls, so a source that throttles after two
  is unreliable *as a primary* — it would trip the fallback constantly. That, not a
  404, is why it is demoted.
- **The 404 is real but only on the wrong host.** `https://www.blockchain.com/rawaddr/…`
  and `https://api.blockchain.com/v3/rawaddr/…` both return **404** — `rawaddr` is a
  `blockchain.info` path that does not exist on those hosts. The code uses neither,
  so this 404 never reaches the module; it is recorded only to explain how a "404"
  observation arises (querying the `.com` host instead of `blockchain.info`).
- **Blockstream Esplora is verified working and keyless.** A live depth-1 forward
  trace seeded from the public Satoshi genesis coinbase address
  (`1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa`, a documented historical reference, not case
  data) hit `https://blockstream.info/api/address/1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa/txs`
  and parsed **25 real transactions** into `Wallet`/`Transaction` entities carrying
  real txids as `evidence_id` (sample txid
  `431ca4bdf378ce4d00debb5be4cc3e59135434c4a88f766e8485de0c41e764e2`).
  `FallbackBitcoinSource.fallback_events` was **empty** — the primary resolved the
  hop directly, no fallback needed. So the keyless source is primary *specifically
  because it succeeded on a real call*.

This carries the same standing as the Etherscan V2 and Ransomware.live findings:
an external API's real, current behaviour is established by a live call, and the
recorded reason for a design choice is the behaviour actually observed — not the
behaviour assumed when the choice was proposed.

### Blockchain.com fallback rewired to the authenticated Explorer Gateway (Prompt 3.2 follow-up)

**Decision (2026-08-26).** The Blockchain.com fallback backend was rewired from the
old public `blockchain.info` GET endpoints (`rawaddr`/`rawtx`) to the **authenticated
Explorer Gateway**. Blockstream remains primary; only the fallback changed.

- **Base URL:** `https://api.blockchain.info/explorer-gateway-kt` (the `servers`
  entry in `docs/vendor/blockchain-openapi.json`, the key's OpenAPI spec).
- **Auth:** the API key is sent in the **`X-Explorer-Auth-Key` HTTP header**, sourced
  from `BLOCKCHAIN_COM_API_KEY` in the environment (R7 — never a query parameter,
  never `X-API-KEY`, never hardcoded). A keyless call is allowed but gets default
  rate limits.
- **Transport:** both endpoints are **`POST` with a JSON body** — the gateway models
  a *read* as POST-as-query. `JsonHttpClient` gained a `post_json` for this; it still
  never mutates remote state.
- **Address transactions:** `POST /btc/address/transactions`, body
  `{"address", "limit", "offset"}`, response `{"transactions": [...], "limit",
  "offset"}`. **Offset-paginated** (`offset` 0, 50, 100 …, max `limit` 50), bounded by
  `bitcoin_fallback_max_pages` (default 10) so a high-volume address cannot trigger a
  self-inflicted DoS.
- **Single transaction by hash:** `POST /btc/transaction`, body `{"txId"}`, response
  a single `HaskoinTransactionResponse`.
- **Field mapping (verified against live responses, not the schema alone):** `txId` →
  txid, `time` (unix, nullable) → timestamp, `inputs[].{address, value}` and
  `outputs[].{address, value}` → legs, `value` in **satoshis**.

**Two docs-vs-reality corrections, established by live keyed calls (not assumed).**
The endpoint usage as first stated did **not** match the live API; recorded so the
next person does not rebuild the wrong wiring:

1. **`POST /btc/address` returns balance, not transactions.** A live keyed call to
   `/btc/address` with body `{"network":"BTC","address":…,"page":0}` returns HTTP 200
   with an *address-balance* object (`confirmed`, `unconfirmed`, `utxo`, `txCount`,
   `received`) and **no transactions array** — the `network`/`page` fields are ignored.
   The transactions live at the **separate** path `POST /btc/address/transactions`.
   Wiring the fallback to `/btc/address` would have fetched a balance and parsed
   **zero transactions** — a silently non-functional fallback. The spec
   (`getBtcAddress` = "Address balance") agrees with the live call.
2. **Pagination is `offset`/`limit`, not `page`.** The transactions endpoint pages by
   `offset` (0, 50, 100 …); there is no `page` parameter. An `offset` past the last
   page returns an `{"error": …}` body (a wrapped "Haskoin … returned 404"), **not**
   an empty list — so pagination stops at the first short page (fewer than `limit`
   rows) and treats a missing `transactions` array as end-of-pages (but as a hard
   failure on the *first* page, so a genuine unreadable seed is never swallowed).

**Verified live (2026-08-26).** Forcing the fallback path (primary made to fail) so
the real keyed gateway resolves the hop, a call for the public Satoshi genesis address
(`1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa`, a documented reference, not case data) parsed
**500 real transactions** (10 offset pages × 50) into `Wallet`/`Transaction` legs
carrying real txids as `evidence_id` — sample txid
`431ca4bdf378ce4d00debb5be4cc3e59135434c4a88f766e8485de0c41e764e2`, input
`bc1qzha0yankhyttrqvycggkthh4zcz993e2eljeqq` for `0.00036576` BTC — with
`fallback_events` recording that the fallback served the hop. The `POST /btc/transaction`
single-tx path parsed the same txid live (1 input, 3 outputs). Test:
`test_integration_real_blockchain_com_fallback_keyed` (`@pytest.mark.integration`,
makes a real keyed call); the Blockstream-primary test
(`test_integration_real_bitcoin_shallow`) is retained.

**Why it stays fallback, not primary.** The gateway's **rate limits are not
numerically documented** — the spec's only mention is that keyless requests "fall back
to the default rate limits," with no numbers anywhere (no `x-` extension, nothing in
`info.description`). A source whose throughput ceiling is unknown cannot be trusted to
gate a multi-hop trace, whereas Blockstream is verified to tolerate that volume. So
Blockstream stays primary and the authenticated Blockchain.com gateway backs it up.

### Etherscan free tier: 1,000-record cap + mandatory pagination (Prompt 3.1 follow-up)

**Finding (2026-07-01 API change).** The Etherscan free tier **dropped its per-request
record cap from 10,000 to 1,000** and requires `page`/`offset` pagination to read
beyond it. A single unpaginated `account` request (`txlist`, `txlistinternal`,
`tokentx`) now returns **at most 1,000 records with HTTP 200 and no error** — so a busy
address's history is **silently truncated**. That is missing evidence with no signal:
exactly the forensic defect this platform exists to prevent. It is worse with
Etherscan's default `sort=desc`, which keeps only the **newest** 1,000 — the wrong
slice for a backward (source-of-funds) trace, which needs the oldest.

**The defect as it existed.** `EtherscanSource.address_transactions` made **one**
`txlist` request with no `page`/`offset` and returned whatever came back. It did not
call `txlistinternal` or `tokentx` at all, and it had no notion of the record cap. A
trace of any address with >1,000 external transactions silently lost the remainder —
and, because the loss happened inside the data source, the engine's breadth-cap
truncation marker never fired for it, so the trace *reported as complete* was not.

**The fix.**
- **Pagination.** Each of `txlist`, `txlistinternal`, `tokentx` is paged with
  `page`/`offset` (`offset` = the 1,000 page size), `sort=asc`, following pages until a
  short page (fewer than 1,000 rows) ends the set.
- **Explicit truncation marker (never a silent stop).** Pagination is bounded by
  `evm_max_pages_per_address` (default 10 → 10,000 records/action). Reaching the cap
  with a still-full final page records an `EtherscanTruncation(address, action,
  records_retrieved, page_cap)`, which the module surfaces as a probabilistic finding —
  same discipline as the engine's breadth truncation and the mixer/IOC suppression
  logs. The investigator sees that the address's history was capped and that
  transactions beyond it were not retrieved. A truncated trace is never reported as
  complete.
- **ERC-20 asset labelling (no value conflation).** `txlist`/`txlistinternal` move
  native ETH (value in wei → whole ETH). `tokentx` moves a **token**, so its
  `NormalizedTx` carries `asset`/`asset_contract`/`asset_decimals` and the amount is
  scaled by the token's decimals — a token flow is never read as an ETH flow of the same
  magnitude (5000 USDC ≠ 5000 ETH). The Transaction entity records the asset.
- **≤ 5 calls/second.** The Etherscan free tier rate-limits at 5/s. The EVM path's
  rate-limiter interval is floored at 1/5 s (`_ETHERSCAN_MIN_INTERVAL_SECONDS`) even if
  the global `min_query_interval_seconds` is configured faster, while a stricter global
  interval is still honoured.

**Verified live (2026-08-26).** A depth-0 fetch of the public Ethereum Foundation
address (`0xde0B295669a9FD93d5F28D9Ec85E40f4cB697BAE`, a documented reference, not case
data) with `page_size=1000, max_pages=2` retrieved **4,813 transactions** across the
three actions (txlist 2,000 + internal 813 + token 2,000) — decisively **more than one
1,000-record page**, proving pagination works. Two `EtherscanTruncation` markers were
recorded (`txlist` and `tokentx`, each capped at 2,000 over 2 pages); `txlistinternal`
(813 rows) ended naturally with no false marker. A sample token transfer parsed as
`asset=FUCK, decimals=4, amount=69.69` — correctly a token quantity, not a 10¹⁸-scaled
ETH figure. Test: `test_integration_real_evm_pagination_busy_address`
(`@pytest.mark.integration`, real keyed call), asserting `retrieved > 1000 OR a
truncation marker` — so the bug cannot pass untested against a small address.

### MalwareBazaar / VirusTotal IPv6 endpoints hang; the classifier pins IPv4 (Prompt 3.4)

**Finding (2026-08-27).** `mb-api.abuse.ch` (MalwareBazaar) and `www.virustotal.com`
(VirusTotal) publish AAAA records, but from some networks their **IPv6 endpoints time
out** — the TLS handshake hangs until the socket timeout fires (`_ssl.c:993: handshake
operation timed out`) — while their **IPv4 endpoints respond normally** (`curl -4
https://www.virustotal.com/api/v3/files/<hash>` returns HTTP 200/401, the expected
authenticated/unauthenticated response). This is the same class of environment/routing
finding as the Zeek and Etherscan notes above: not a code defect and not a general
egress block, but a broken IPv6 path that stalls a lookup. Left unaddressed it looks
like an "API is down / unreachable" failure, when IPv4 works.

**The fix.** The classifier pins **IPv4** for both reputation sources at the **source
layer**, so the pin applies however the source's `JsonHttpClient` was built (urllib
offers no per-request address-family switch; a client-level opener is easy to bypass —
e.g. a test that constructs the source's client directly). `modules/analysis/classifier/
ipv4.py` provides `pin_ipv4(*hosts)`, a context manager that replaces
`socket.getaddrinfo` **for the duration of one lookup**, forcing `AF_INET` **only for the
named host(s)** and delegating every other host to the original resolver, then restoring
it in a `finally`. `MalwareBazaarSource.lookup` / `VirusTotalSource.lookup` wrap their
one network call in `with pin_ipv4(<their own host>): …`. `http.client`'s
`create_connection` looks `getaddrinfo` up as a module global at call time, so the patch
takes effect for the real connection; TLS certificate verification is unchanged (only
the address family differs). The VT 4/min + 500/day budget and the MalwareBazaar
`query_status` handling are untouched.

**Why this is safe for other modules.** The patch is (a) scoped and restored — active
only for the millisecond a lookup resolves — and (b) host-specific: it changes
resolution for the named reputation host only, so a concurrent resolution of any *other*
host during that window is passed straight through with its family intact. It does **not**
globally break IPv6. Nothing outside the classifier's source layer is touched (an earlier
attempt injected an IPv4 opener into the shared `JsonHttpClient`; that was reverted, since
it changed a shared module and was bypassed by any caller that built the client itself).

**Why record it.** A later maintainer seeing IPv4-forcing in one module and nowhere else
needs to know it is deliberate and host-specific, not an oversight — and that the pin is
the fix for a handshake hang, not a workaround for a filtered network. If these hosts fix
their IPv6 routing, the pin can be removed; until then it prevents a multi-second stall
(up to the socket timeout) per lookup.

### Neo4j `NEO4J_`-prefix collision crash-loops the container (Prompt 4.1)

**Finding.** Neo4j 5.x reads **every** environment variable named `NEO4J_<setting>` as a server
configuration setting, and with strict config validation ON (the 5.x default) it **refuses to
boot** — restart-looping — if it sees a `NEO4J_`-prefixed var that is not a real setting. The
`neo4j` service's `env_file: .env` loads the whole `.env`, which also carries the vars the
`correlation.graph` **client** needs — `NEO4J_URI`, `NEO4J_USER`, `NEO4J_PASSWORD` — plus, in the
old `.env.example`, `NEO4J_HEAP` and `NEO4J_PAGECACHE`. None of those are valid Neo4j settings
(the real names are `server.memory.heap.*` / `server.memory.pagecache.size`, mapped in the compose
`environment:` block as `NEO4J_server_memory_*`), so the container saw five bogus settings and
crash-looped before ever accepting a Bolt connection. The failure is at *container boot*, so it
looks like "Neo4j won't start", not "bad config" — easy to misdiagnose as an image/arch problem.

**Why it matters.** Layer 4 (`correlation.graph`) is the Postgres→Neo4j projection; its whole
integration surface is a reachable Neo4j. If the container never boots, the mirror can't be built
or verified, and the strong-merge / weak-`SAME_AS` / tier-separation guarantees can't be exercised
against real Cypher.

**The fix (two parts).**
1. `docker-compose.yml` sets `NEO4J_server_config_strict__validation_enabled: "false"` on the
   `neo4j` service, so the server *ignores* the stray `NEO4J_`-prefixed client vars instead of
   dying on them. This is the robust fix: the `.env` is shared between the container and the
   client, and the client vars legitimately need the `NEO4J_` prefix.
2. `.env.example` no longer lists `NEO4J_HEAP` / `NEO4J_PAGECACHE` — they were the avoidable half
   of the collision. Heap and page cache come from the compose defaults (`:-512m`) and are
   overridden in `docker-compose.yml`, never via a bare `NEO4J_`-prefixed var in `.env`. The
   template now lists only the vars actually needed: `NEO4J_AUTH` (container) and
   `NEO4J_URI` / `NEO4J_USER` / `NEO4J_PASSWORD` (client).

**The general rule this establishes.** *A shared `.env` loaded into a service whose runtime treats
env vars as config is a namespace collision waiting to happen.* When a container consumes a prefix
(`NEO4J_`, `POSTGRES_`, …) as configuration, keep client-only vars out of that service's env, or
disable strict validation so unknown vars are tolerated — and never let a convenience alias
(`NEO4J_HEAP`) shadow the tool's real setting name.

## 15. Forward §5 review — entity types for Phase 3 (done before Phase 3)

Entity-type drift has forced two mid-build §5 changes (`URL` at 2.1, `VictimOrg`
at 2.7). This is a forward review so Phase 3 starts with §5 already complete and
no analysis module has any reason to touch the constitution mid-build. Reviewed
against the current §5 (25 types). **No types are added here** — the candidates in
the last section await an explicit, batched §5 authorization.

Modules reviewed: the two gated ingestion modules (memory 2.3, cloud+BEC 2.6) and
the five analysis modules (crypto 3.1, mixer 3.2, contract 3.3, classifier 3.4,
osint 3.5).

| Module | Entity types it will emit — all in §5 unless flagged | Needs a type §5 lacks? |
|---|---|---|
| **memory (2.3)** | Process, Mutex, RegistryKey, IP, Domain, FileHash, Device (drivers/modules), MitreTechnique (behaviours), Account (logged-on) | No |
| **cloud+BEC (2.6)** | Account, Identity, AccessKey, OAuthApp, SessionToken, CloudResource, IP, Domain, URL, EmailAddress, EmailMessage | No |
| **crypto (3.1)** | Wallet, Transaction | Borderline — a **CryptoService/Exchange** cluster node (Binance, a market). Mappable to `Alias` or a wallet attribute; a distinct type is cleaner for "which cases touch service X". |
| **mixer (3.2)** | Wallet, Transaction | Borderline — same **CryptoService** question, for the mixer as a service (e.g. Tornado Cash). Same alternatives. |
| **contract (3.3)** | Wallet (contract address), Transaction, FileHash (bytecode) | Likely — **SmartContract**, a deployed contract distinct from an EOA `Wallet`. Shares Wallet's address format/EIP-55 normalizer, so `Wallet` + `is_contract` attribute could serve; a distinct type keeps EOA vs contract separable for the contract-analysis module. |
| **classifier (3.4)** | FileHash, MitreTechnique; if behavioural also Process/Mutex/RegistryKey (all in §5) | Likely — **MalwareFamily** (Emotet, LockBit). Not an actor (`ThreatActor`) nor a `Campaign`; `Alias` could hold the name but its semantics are actor handles, not malware. |
| **osint (3.5)** | EmailAddress, Domain, IP, URL, Alias (handles), Identity (people), Account (profiles), Wallet | Yes — **PhoneNumber** has no reasonable §5 home; OSINT routinely pivots on it. Possibly **Location** (physical address/geo), lower confidence. |

### Candidate §5 additions (NOT added — for a single explicit batch authorization)

Listed most- to least-confident, each with the existing-type fallback so the
decision is "add a distinct type" vs "map onto an existing type + attribute":

1. **`PhoneNumber`** (osint 3.5) — HIGH. No existing §5 type fits; OSINT pivots on it. No good fallback.
2. **`SmartContract`** (contract 3.3) — MEDIUM. Fallback: `Wallet` + `is_contract` attribute (shares the address normalizer).
3. **`MalwareFamily`** (classifier 3.4) — MEDIUM. Fallback: `Alias` (semantically a stretch).
4. **`CryptoService`** (crypto 3.1, mixer 3.2) — MEDIUM/LOW. Fallback: `Alias` or a wallet cluster attribute.
5. **`Location`** (osint 3.5) — LOW. May be out of scope; flag only.

If none of 2–5 is added, those modules map onto the fallbacks and emit only §5
types (no constitution pressure); only **`PhoneNumber` (1)** has no fallback and
would otherwise force a mid-build §5 change during 3.5. memory (2.3) and cloud+BEC
(2.6) are fully covered by §5 as-is.

### Decision (Prompt 2.7 — explicit §5 authorization)

After the forward review above, exactly **two** types were authorized and added
to §5 (CLAUDE.md) and `core.contracts.EntityType`, kept in sync, as an explicit
batch — so Phase 3 starts with §5 complete and no analysis module touches the
constitution mid-build:

- **`PhoneNumber`** — normalized to E.164 when a country is determinable (leading
  `+` or `00` prefix → `+<digits>`); otherwise digit-stripped with the country
  never guessed (the absence of a leading `+` records that limitation). Raw form
  in `value`, canonical in `normalized_value`.
- **`MalwareFamily`** — normalized to a lowercase canonical family name; family
  aliases (e.g. Emotet/Geodo) are a correlation-layer concern, not entity
  canonicalization, and are not resolved by the normalizer.

**Rejected — do not re-litigate.** Three candidates were considered and
deliberately NOT added; the modules use existing-type fallbacks:

- **`SmartContract`** (contract 3.3) → `Wallet` + an `is_contract` attribute,
  reusing the EIP-55 address normalizer. EOA vs contract is an attribute, not a
  new node type.
- **`CryptoService`** (crypto 3.1 / mixer 3.2) → a wallet-cluster **label**
  (attribute, or `Alias`), never a distinct node — consistent with "a cluster
  label is metadata, not a conclusion".
- **`Location`** (osint 3.5) → an **attribute** on the relevant entity, not an
  entity in its own right.

The graph gains a node type only for a first-class, correlatable identifier; the
above three are properties of existing nodes.

## 16. Unit C3 — Keyword OSINT Collection (scope addition, authorized post-2.7)

C3 is a new Layer-1 ingestion unit, the **first genuine scope addition beyond
the original 18** — authorized explicitly. The project is now **19 units**. This
section records the design; no code is built here.

### Purpose

Given a keyword and a source set, collect matching external data and bring it into
the case through the normal evidence pipeline. It is an **ingestion front-end, not
a standalone search product** — its output is `Entity[] + Relationship[]` that
joins the case graph (thesis, Part 3). If it ever returned free-standing "search
results" it would become a second product and violate D3; it does not.

### Sources (all authorized, each with its gate)

- **API sources** (Shodan, VirusTotal, news/CTI APIs) — clean provenance.
- **Open web** on an **investigator-provided allowlist**.
- **Arbitrary / suspect domains** — only behind a **per-case authorization flag
  naming the authorizing party**, the same mechanism as C2 dark web. An un-gated
  crawl of arbitrary domains produces inadmissible evidence and risks
  unauthorized-access and OPSEC-leak (R9) exposure.

### Results enter the case (dual path, by source reliability)

- **Clean API sources → confirmed evidence:** hashed, custody-tracked,
  provenance-stamped (source URL + fetch time), then run through IOC extraction
  (`ingestion.ioc`) to yield entities.
- **Open-web scrapes → probabilistic indicators** (like C2): confidence,
  `method_description`, `limitations`; land in `probabilistic_findings`.

### Trigger (Shadow Agent constraint preserved — D2 / R5 / R6)

The investigator triggers a search manually, OR the Shadow Agent **suggests** a
search and the investigator clicks go. The agent **never crawls autonomously**.
The removal test still holds: deleting the agent leaves C3 fully usable by the
investigator.

### Offline mode

Case-level offline mode **hard-blocks all outbound collection** from C3, the same
as every other external connector.

### Build placement

Built after **Prompt 3.4** (classifier), together with / just before **Prompt
3.5** (OSINT profiling), because it shares collection, provenance, and
confirmed/probabilistic-split logic with 3.5.

### Entity-type forward check (like §15)

C3 emits no novel indicator types — the entities are the IOCs/OSINT indicators
extracted from what it collects, and API host/service data (Shodan ports/banners,
VT verdicts) maps to attributes on the `IP`/`Domain`/`FileHash` node, not to new
types. All of these are already in §5:

| Entity type | Emitted from | In §5? |
|---|---|---|
| IP | Shodan hosts, VT, IOC extraction | Yes |
| Domain | Shodan, VT, IOC extraction | Yes |
| URL | captured page **address**, IOC extraction | Yes |
| FileHash | VT verdicts, files referenced in captured text | Yes |
| EmailAddress | IOC/OSINT extraction | Yes |
| PhoneNumber | OSINT extraction | Yes (added 2.7) |
| Wallet | IOC extraction | Yes |
| Alias / Identity / Account | OSINT handles / people / profiles | Yes |
| Mutex / RegistryKey | IOC extraction from captured text | Yes |
| ThreatActor / Campaign / MitreTechnique | news / CTI APIs | Yes |
| MalwareFamily | VT / CTI context | Yes (added 2.7) |

**Candidate gap — flagged, NOT added: `WebResource`.** The one type §5 may not
cover is the **captured web page / document itself** — a specific fetch (content +
content-hash + fetch time + title/MIME) — as a first-class, correlatable node,
distinct from:

- its **`URL`** (the address — URLs rot and change; the same URL can serve
  different content over time), and
- the **IOCs extracted from it** (those are the indicators, not the container).

Two ways to represent a capture, for you to decide:

- **Fallback (no new type):** treat the capture purely as **Evidence** (Layer 2:
  hashed, custody-tracked) plus a `URL` (address) and a `FileHash` (content hash),
  linked by `evidence_id`. Cheapest, but `FileHash` is semantically the
  malware/file-sample type — using it for an OSINT web capture **conflates OSINT
  captures with malware samples** in correlation, and gives the document no
  queryable node or metadata (title, fetch time, snippet).
- **`WebResource` type:** a distinct node for "this captured document/page/paste/
  article", keyed on the capture (e.g. canonical URL + content hash), carrying
  document metadata. Lets a case correlate on "the same article/paste/leaked
  document appeared elsewhere" without polluting `FileHash`, and gives 3.5 (OSINT
  profiling) a clean node to hang a profile on.

Recommendation: this is a real candidate (OSINT's value is often the *document*,
not just the address), but it is **not added here**. Per §15's rule, it awaits an
explicit, batched §5 authorization. Every other type C3 needs is already in §5, so
absent `WebResource`, C3 has no reason to touch the constitution mid-build.

### Decision — `WebResource` authorized (single addition, post C3 forward check)

After the C3 forward check above, **`WebResource` was authorized and added** to §5
(CLAUDE.md) and `core.contracts.EntityType` — a **single, explicit addition,
distinct from the PhoneNumber/MalwareFamily batch** (§15). It is the one type C3
needed that §5 did not cover.

- **Semantics.** A `WebResource` is one specific fetch of web content: the content,
  its content-hash (SHA-256), fetch timestamp (UTC + R8 companion at the emitting
  layer), and source URL. It is **not** the address (that is `URL`) and **not** a
  file sample (that is `FileHash`).
- **Identity is the content, not the address.** `normalized_value` is the SHA-256
  of the fetched content, lowercase hex, so the same document captured from two
  places correlates on content; two fetches of the same bytes are one
  `WebResource`, and the same URL serving different bytes are different
  `WebResource`s. The source URL and fetch time are provenance attributes, not
  identity.
- **Why not `URL` or `FileHash` (do not re-litigate).** A `URL` is the address —
  URLs serve different content over time, so they cannot identify a specific
  capture. `FileHash` is the malware/file-sample type; forcing an OSINT web capture
  onto it conflates OSINT captures with malware samples in correlation and leaves
  the document with no queryable node of its own. A distinct type keeps the two
  apart while still keying on content hash.

## 17. Contract change — `ModuleResult.output_type` + derived `is_probabilistic` (Prompt 3.1)

**What changed (contracts-code, does NOT touch CLAUDE.md).** `core.contracts`
`ModuleResult` gained a **required** `output_type` field and a **derived**
`is_probabilistic` property. This is a change to the plugin-contract *code*, not to
the constitution: §4/R4's meaning is unchanged; the change makes the existing rule
harder to violate.

**Why — one source of truth, no drift.** Whether a result is probabilistic must
have exactly one source of truth. `is_probabilistic` is a `@property` returning
`self.output_type == "probabilistic"` — it is **never stored independently**, so it
cannot disagree with `output_type`. A module builds its result from its own
declared tier (`ModuleResult(output_type=self.output_type, …)`), and
`validate_result(module.output_type, result)` **rejects a result whose tier
contradicts the module that produced it** before any confidence check. So a
probabilistic module cannot emit a confirmed-tier result, or vice versa. Tests:
`test_is_probabilistic_is_derived_from_output_type`,
`test_validate_result_rejects_module_result_tier_mismatch`, and
`test_module_result_rejects_unknown_output_type_at_construction`
(`tests/test_contracts_module.py`).

**Blast radius (recorded, so it is not re-litigated).** All five modules
(`ioc`, `network`, `cti`, `darkweb`, `crypto`) now construct
`ModuleResult(output_type=self.output_type, …)` and annotate their class attribute
as `OutputType` (aligning them with the `ForensicModule` protocol, which already
declared `OutputType`). `mypy --strict` and the full suite pass.

## 18. Crypto tracing scope — address clustering is deliberately NOT here (3.2/4.3)

**Every address is its own node.** The multi-hop engine
(`modules/analysis/crypto/engine.py`) treats each address as an independent graph
node. It performs **no address clustering** — it never asserts that two addresses
belong to one wallet/entity, and it never labels an address as an exchange, mixer,
or service. It emits only what the chain proves: address A funded address B in
transaction C, with a confidence.

**Why this is recorded.** Clustering (multiple addresses = one controlling entity)
and service/exchange labelling are **3.2/4.3 concerns**, not this module's. This
note exists so a later clustering/attribution layer knows it is **adding**
behaviour on top of a per-address graph, **not correcting** a clustering the engine
already did. The engine's output is intentionally the raw, un-clustered flow graph;
merging nodes is a separate, later, explicitly-authorized step.
