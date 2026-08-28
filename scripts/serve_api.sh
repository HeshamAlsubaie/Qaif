#!/usr/bin/env sh
# Canonical API launcher (shell convenience wrapper).
#
# Delegates to scripts/serve_api.py, which loads .env and serves
# modules.api.app:create_app on the CANONICAL port 8000. The port lives in
# exactly one place (serve_api.py: CANONICAL_API_PORT) so it can never drift —
# this wrapper intentionally does NOT restate it. Equivalent to `make serve-api`.
#
# On Windows use `make serve-api` or `python -m scripts.serve_api` (§10).
set -eu

# Run from the repository root (the directory ABOVE this script), so the app
# import path and alembic.ini resolve regardless of the caller's CWD.
here=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$here"

# Prefer the project virtualenv's Python; fall back to whatever `python` is on PATH.
if [ -x ".venv/bin/python" ]; then
  PY=".venv/bin/python"
else
  PY="python"
fi

exec "$PY" -m scripts.serve_api
