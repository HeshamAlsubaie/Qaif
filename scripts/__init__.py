"""Operator/developer scripts (glue, not domain logic).

Everything here is a thin, env-configured entrypoint that reuses the platform's real modules — it
adds no new forensic semantics of its own. Scripts are run by a human operator (never wired into
the application surface) and read all configuration from the environment (R7).
"""

from __future__ import annotations
