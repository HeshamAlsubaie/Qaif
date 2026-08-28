# QAIF — National DFIR Intelligence Platform

**QAIF** (قائف — *the tracker who reads physical traces*) is a Digital Forensics
& Incident Response (DFIR) intelligence platform.

Its thesis: **one piece of evidence enters from any source, becomes normalized
entities and relationships, and joins a single case graph under a single chain
of custody.** Every module is either an *evidence source* or a *correlation
engine* — none owns its own database, UI, or report. Forensic integrity is
non-negotiable (see the R1–R10 rules in [`CLAUDE.md`](CLAUDE.md) §2): the
original evidence is never modified, hashes are re-verified before every run,
chain of custody is append-only, and AI output is advisory and physically
separated from confirmed evidence.

> **This project is developed with AI assistance using [Claude Code](https://claude.com/claude-code).**

To bring the whole system up (data services → migrations → role provisioning →
seed → API on port **8000** → frontend), follow the exact ordered commands in
[`RUNNING.md`](RUNNING.md).

## Requirements

- macOS on Apple Silicon (arm64)
- [pyenv](https://github.com/pyenv/pyenv) with Python 3.12 (`.python-version`
  pins 3.12.11) — **do not use the system Python**
- Docker Desktop

## Run locally on macOS / arm64 (`core` profile)

The default `core` profile (postgres, redis, minio, api) runs comfortably in
16 GB RAM. All images are arm64-native — nothing runs under x86 emulation.

```sh
# 1. Configure environment
cp .env.example .env      # then fill in values (never commit .env)

# 2. Python toolchain
make install              # creates .venv from pyenv 3.12 and installs dev deps
make hooks                # install the secret-scanning pre-commit hook

# 3. Start the core stack
docker compose --profile core up -d

# 4. Quality gates
make lint                 # ruff format --check + ruff check
make type                 # mypy --strict
make test                 # pytest with coverage
```

Bring up the heavier stack (adds neo4j + celery workers) only when needed:

```sh
docker compose --profile full up -d
```

## Running the stack (API on :8000)

The API always serves on the **canonical port 8000** (hardcoded in
`scripts/serve_api.py`) so it never drifts. After the data services are up and
migrated, the ordered bring-up is:

```sh
make migrate          # alembic upgrade head (owner connection)
make provision-roles  # enable LOGIN for qaif_app/qaif_agent from .env (dev bootstrap)
make seed             # seed the demo case (id 700001)
make serve-api        # serve the read-only API on 127.0.0.1:8000
```

`make provision-roles` is not optional on a fresh database: migrations create the
least-privilege roles `NOLOGIN`, so the API cannot connect until their login is
provisioned. The frontend's `VITE_API_BASE_URL` must be `http://localhost:8000`.
Full ordered instructions (including `docker compose`) are in
[`RUNNING.md`](RUNNING.md).

## Deployment: Windows + Docker Desktop

The deploy target is **Windows + Docker Desktop (WSL2 backend, linux/amd64)**.
Every image publishes both `linux/arm64` and `linux/amd64` manifests, so the
same `docker-compose.yml` runs on the amd64 Windows host without change. Line
endings are forced to **LF** via [`.gitattributes`](.gitattributes) so Windows
checkouts do not corrupt shell scripts or test fixtures.

See [`docs/ENVIRONMENT.md`](docs/ENVIRONMENT.md) for the full environment
constraints, the CAPEv2/unit-52 limitation, and the compose-profile rationale.

## Layout

See [`CLAUDE.md`](CLAUDE.md) §8 for the authoritative repository layout and the
architecture (five layers, strict downward dependency) in §3.
