# Running the QAIF stack locally

The exact, ordered commands to bring the whole system up on a fresh machine. This kills the two
problems that have bitten before: **API port drift** (the API always serves on **8000** now) and the
**role-provisioning gap** (the least-privilege DB roles are created `NOLOGIN` by migrations and must
be given a login before the API can connect).

> Prerequisites: `make install` has been run (`.venv` exists), and `.env` is filled in
> (`cp .env.example .env`). Every command below reads configuration from `.env` (R7).

---

## The six steps

```sh
# 1. Data services (Postgres + Neo4j). Postgres is in both profiles; Neo4j is full-only.
docker compose --profile full up -d postgres neo4j

# 2. Schema — migrations run as the OWNER (DATABASE_URL). Creates roles, append-only
#    custody/audit enforcement, and grants (0004/0005/0006).
make migrate                     # == alembic upgrade head

# 3. Enable LOGIN for the least-privilege roles (DEV bootstrap, once per fresh DB).
#    Migrations create qaif_app / qaif_agent as NOLOGIN; this sets LOGIN + the password
#    from .env so the API's SELECT-only read path can actually connect. Idempotent.
make provision-roles

# 4. Seed the demo case (id 700001). Idempotent: detect-and-skip (custody is append-only, R3).
make seed                        # == python -m scripts.seed_case

# 5. Serve the read-only API on the CANONICAL port 8000 (hardcoded; never drifts).
make serve-api                   # == uvicorn modules.api.app:create_app --factory --host 127.0.0.1 --port 8000

# 6. Frontend (separate repo, ~/qaif-frontend). Point it at the API on 8000.
#    In ~/qaif-frontend/.env.local:  VITE_API_BASE_URL=http://localhost:8000
npm run dev
```

Then open the console, load case **700001**, and the Overview + detail pages populate from the live
API. The API base is `http://localhost:8000`.

The frontend dev server may land on **5173 or 5174** — Vite bumps to 5174 when 5173 is already in
use. **Both ports are allowed by the API's dev CORS** (along with their `127.0.0.1` variants), so the
console reaches the API on whichever one Vite picks — no browser-security workaround is needed. This
is a dev-only allow-list, explicit and never a wildcard `*` (see `API_CORS_ORIGINS` in `.env` /
`DEFAULT_CORS_ORIGINS` in [`modules/api/config.py`](modules/api/config.py)).

---

## Why these steps exist (don't skip 3)

- **Port 8000 is canonical.** It is hardcoded once, in
  [`scripts/serve_api.py`](scripts/serve_api.py) (`CANONICAL_API_PORT`). `make serve-api`,
  `docker-compose.yml`, `.env.example`, and the frontend all agree on `8000`. Do not reintroduce a
  second port.
- **Roles are `NOLOGIN` by design.** Migration `0004` creates `qaif_app` and `0006` creates
  `qaif_agent`, both `NOLOGIN` with no password — privileges are managed by migrations, but a role
  can't be *used* until a login is provisioned. In production the secret manager does this; locally,
  [`make provision-roles`](scripts/provision_roles.py) does the same
  `ALTER ROLE … WITH LOGIN PASSWORD` (the identical bootstrap the test-suite uses). Skipping it is
  what broke reads before (the API connects as `qaif_app` and got *"password authentication
  failed"*).
- `qaif_agent` (step 3) is only provisioned if `AGENT_DATABASE_URL` is set — it's optional and only
  needed to run the Layer-5 shadow agent.

## Notes

- `make serve-api` fails fast with *"address already in use"* if something else holds port 8000 —
  free that port (the API's canonical port is not negotiable) rather than moving the API.
- Migrations run as the **owner** (`DATABASE_URL`); the running API uses the least-privilege
  **`qaif_app`** (`APP_DATABASE_URL`). The one audited write endpoint (R6 suggestion review) also
  uses `qaif_app`. See [`docs/ENVIRONMENT.md`](docs/ENVIRONMENT.md) for the full role split.
- For a lighter bring-up you can use `docker compose --profile core up -d postgres` (Neo4j is only
  needed for `/graph` projection; `/graph` reads entities/relationships from Postgres regardless).
