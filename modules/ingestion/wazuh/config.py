"""Configuration for the Wazuh alert-feed source — env-driven (R7), read-only.

Every connection detail comes from the environment; nothing is hardcoded (R7), and the names appear
in ``.env.example``. Like an unconfigured CTI source, the Wazuh source is DORMANT until its
URL + user + password are all set (:attr:`WazuhConfig.configured`): until then the feed degrades
gracefully and the endpoint reports "unavailable", never fabricating data.

``verify_tls`` defaults to ``False`` (mirroring ``MISP_VERIFY_TLS`` but with the opposite default):
a Wazuh Indexer ships with a SELF-SIGNED certificate, so verification is off by default for the lab
box and can be turned on for a properly-provisioned deployment.

The Indexer accumulates STALE historical indices (e.g. ``wazuh-alerts-*-2025.*``) that are NOT
current data. :attr:`WazuhConfig.index_expression` excludes them via OpenSearch negative-index
syntax so old test data can never pollute a live timeline; the exclusion is configurable
(``WAZUH_EXCLUDE_INDICES``) and documented.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field

_TRUTHY = frozenset({"1", "true", "yes", "on"})

# The current-alerts index pattern and the stale indices excluded from it by default. The 2025.*
# indices are historical test data on the lab box; excluding them keeps a live feed clean.
_DEFAULT_INDEX_PATTERN = "wazuh-alerts-*"
_DEFAULT_EXCLUDE_INDICES = "wazuh-alerts-*2025*"


@dataclass(frozen=True)
class WazuhConfig:
    """Runtime configuration for the read-only Wazuh alert feed.

    * ``url`` / ``user`` / ``password`` — the Indexer endpoint and basic-auth credentials (R7). All
      three are required; any missing => the source is dormant (:attr:`configured` is ``False``).
    * ``verify_tls`` — TLS verification, default ``False`` for the self-signed Indexer cert.
    * ``index_pattern`` — the alerts index pattern (default ``wazuh-alerts-*``).
    * ``exclude_indices`` — index patterns to EXCLUDE (default the stale ``2025.*`` indices),
      applied as OpenSearch negative-index targets in :attr:`index_expression`.
    * ``timeout_seconds`` / ``default_size`` / ``max_size`` — HTTP timeout and the default/cap on
      how many recent alerts a single feed request returns.
    """

    url: str | None = None
    user: str | None = None
    password: str | None = None
    verify_tls: bool = False
    index_pattern: str = _DEFAULT_INDEX_PATTERN
    exclude_indices: tuple[str, ...] = field(default_factory=lambda: (_DEFAULT_EXCLUDE_INDICES,))
    timeout_seconds: float = 15.0
    default_size: int = 50
    max_size: int = 200

    @property
    def configured(self) -> bool:
        """The source is usable only when URL + user + password are ALL present (else dormant)."""
        return bool(self.url and self.user and self.password)

    @property
    def index_expression(self) -> str:
        """The OpenSearch multi-target index expression: the pattern minus each excluded pattern.

        E.g. ``wazuh-alerts-*,-wazuh-alerts-*2025*`` — the leading ``-`` marks a negative target, so
        the stale historical indices are never searched and cannot pollute a live timeline.
        """
        expr = self.index_pattern
        for excluded in self.exclude_indices:
            expr = f"{expr},-{excluded}"
        return expr

    @classmethod
    def from_env(cls) -> WazuhConfig:
        """Build config from the environment (values never hardcoded, R7)."""
        raw_excludes = os.environ.get("WAZUH_EXCLUDE_INDICES", _DEFAULT_EXCLUDE_INDICES)
        excludes = tuple(part.strip() for part in raw_excludes.split(",") if part.strip())
        return cls(
            url=os.environ.get("WAZUH_URL") or None,
            user=os.environ.get("WAZUH_USER") or None,
            password=os.environ.get("WAZUH_PASSWORD") or None,
            verify_tls=os.environ.get("WAZUH_VERIFY_TLS", "false").strip().lower() in _TRUTHY,
            index_pattern=os.environ.get("WAZUH_INDEX_PATTERN") or _DEFAULT_INDEX_PATTERN,
            exclude_indices=excludes,
            timeout_seconds=float(os.environ.get("WAZUH_TIMEOUT", "15")),
            default_size=int(os.environ.get("WAZUH_DEFAULT_SIZE", "50")),
            max_size=int(os.environ.get("WAZUH_MAX_SIZE", "200")),
        )
