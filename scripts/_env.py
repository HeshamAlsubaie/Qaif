"""Load a local ``.env`` file into ``os.environ`` for operator scripts (dev only, R7).

Real deployments inject configuration through the environment / a secret manager; this loader
exists ONLY so the developer entrypoints (``serve_api``, ``migrate``, ``provision_roles``,
``seed_case``) pick up the local ``.env`` without every operator having to ``export`` it by hand.

It NEVER overrides a variable already present in the environment, so an explicit
``APP_DATABASE_URL=... python -m scripts.serve_api`` still wins, and it does no shell interpolation
(values are treated as literals). A missing file is not an error — the caller may already have the
environment populated.
"""

from __future__ import annotations

import os
from pathlib import Path

_QUOTES = {'"', "'"}


def load_env(path: str | Path = ".env") -> int:
    """Parse ``KEY=VALUE`` lines from *path* into ``os.environ`` without overriding existing keys.

    Returns the number of variables newly set. Blank lines, ``#`` comments, and lines without ``=``
    are skipped; a leading ``export`` and one pair of surrounding quotes are stripped. This is not
    shell-equivalent parsing — it is a deliberately small, dependency-free reader for the project's
    simple ``KEY=VALUE`` dev ``.env`` (no interpolation, no multiline).
    """
    env_path = Path(path)
    if not env_path.is_file():
        return 0

    count = 0
    for raw in env_path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("export "):
            line = line[len("export ") :].lstrip()
        key, sep, value = line.partition("=")
        if not sep:
            continue
        key = key.strip()
        if not key:
            continue
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in _QUOTES:
            value = value[1:-1]
        if key not in os.environ:
            os.environ[key] = value
            count += 1
    return count
