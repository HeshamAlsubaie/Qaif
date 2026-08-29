"""Configuration for the Layer-6 read-only API (``modules.api``) — env only (R7).

Nothing here carries a secret value: connection strings and the approver-identity fallback are
read from the environment, never hardcoded. Two database URLs are kept deliberately distinct:

* ``read_database_url`` — the SELECT-only read path (all read endpoints). Defaults to the
  application URL when a dedicated read URL is not provided.
* ``write_database_url`` — the ONE write endpoint (suggestion review): it must ``UPDATE`` a
  suggestion's status and ``INSERT`` one audit row, so it uses the application role.

``approver_identity`` is the FALLBACK source of the R6 approver used only when a review request
omits an explicit ``approver``. It exists so that, before real auth, a review is still attributable
(R10); when JWT auth lands, the identity comes from the authenticated session and this default is
unused — only the *source* changes, never the recorded data.

``promoter_identity`` is the analogous FALLBACK for the case-promotion investigator — a SEPARATE
knob (``API_PROMOTER_IDENTITY``), deliberately distinct from ``approver_identity``: promotion is an
investigator opening a case from their own work, not a human approving an AI claim, so the two
identities must never be conflated. Like the approver, when JWT auth lands the promoter is the
authenticated principal and this default is unused.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field

# Vite's dev origins — the local frontend this API serves during development. Vite lands on 5173
# by default but falls back to 5174 when 5173 is taken, so both ports (and their 127.0.0.1
# equivalents) are allowed. Dev-only and explicit — never a wildcard '*'.
DEFAULT_CORS_ORIGINS: tuple[str, ...] = (
    "http://localhost:5173",
    "http://localhost:5174",
    "http://127.0.0.1:5173",
    "http://127.0.0.1:5174",
)


@dataclass(frozen=True)
class ApiConfig:
    """Runtime configuration for the read-only API.

    * ``read_database_url`` / ``write_database_url`` — the two DB connections (read vs the single
      write). Either may be ``None`` when the app is wired with injected session factories (tests).
    * ``cors_origins`` — allowed browser origins for the local frontend.
    * ``approver_identity`` — the fallback approver id used when a review omits one (R6/R10).
    * ``promoter_identity`` — the fallback investigator id used when a promotion omits one (R10).
      A SEPARATE knob from ``approver_identity`` (see module docstring).
    * ``default_role`` — the fallback access role (``Viewer``|``Investigator``) used when a request
      carries no ``x-qaif-role`` header. When unset (or unrecognized) role resolution FAILS CLOSED
      to ``Viewer`` (least privilege); it is never used to grant Investigator implicitly.
    """

    read_database_url: str | None = None
    write_database_url: str | None = None
    cors_origins: tuple[str, ...] = field(default_factory=lambda: DEFAULT_CORS_ORIGINS)
    approver_identity: str | None = None
    promoter_identity: str | None = None
    default_role: str | None = None

    @classmethod
    def from_env(cls) -> ApiConfig:
        """Build config from the environment (R7).

        The write path uses ``APP_DATABASE_URL`` (the least-privilege ``qaif_app`` role); the read
        path uses ``API_READ_DATABASE_URL`` if set, else the same application URL. Both are read
        verbatim — no credential is ever synthesized here.
        """
        app_url = os.environ.get("APP_DATABASE_URL")
        read_url = os.environ.get("API_READ_DATABASE_URL") or app_url
        raw_origins = os.environ.get("API_CORS_ORIGINS", "")
        origins = tuple(o.strip() for o in raw_origins.split(",") if o.strip())
        return cls(
            read_database_url=read_url,
            write_database_url=app_url,
            cors_origins=origins or DEFAULT_CORS_ORIGINS,
            approver_identity=(os.environ.get("API_APPROVER_IDENTITY") or "").strip() or None,
            promoter_identity=(os.environ.get("API_PROMOTER_IDENTITY") or "").strip() or None,
            default_role=(os.environ.get("API_DEFAULT_ROLE") or "").strip() or None,
        )
