"""Canonical launcher for the Layer-6 read-only API (glue, not domain logic).

Serves ``modules.api.app:create_app`` on the ONE canonical port — **8000** — bound to localhost,
after loading the local ``.env``. The port is hardcoded HERE, in a single place, so it can never
drift between the backend, the docs, and the frontend's ``VITE_API_BASE_URL`` (which must be
``http://localhost:8000``). Run it via ``make serve-api`` or ``python -m scripts.serve_api``.

This adds no forensic semantics: it only wires config (from the environment, R7) into the ASGI
server. The app itself enforces the read-only contract (a single audited write route, R6/R10).
"""

from __future__ import annotations

import uvicorn

from scripts._env import load_env

# The single source of truth for the served API port. Do NOT parameterize this — a fixed,
# hardcoded port is the whole point: it stops the recurring 8000/8124/8420 drift.
CANONICAL_API_HOST = "127.0.0.1"
CANONICAL_API_PORT = 8000


def main() -> int:
    """Load ``.env`` and serve the read-only API on ``127.0.0.1:8000`` (uvicorn app factory)."""
    load_env()
    uvicorn.run(
        "modules.api.app:create_app",
        host=CANONICAL_API_HOST,
        port=CANONICAL_API_PORT,
        factory=True,
        log_level="info",
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
