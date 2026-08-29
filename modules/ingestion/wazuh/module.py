"""The Wazuh alert-feed module — orchestrates config → source → normalize, degrades gracefully.

``WazuhModule`` is a READ adapter, not a :class:`ForensicModule`: a Wazuh alert is a SIGNAL that
launches investigation, never custody-sealed evidence, so this module owns no ``analyze`` /custody
path and touches no database. :meth:`fetch_recent` returns normalized alerts (newest first) wrapped
in an :class:`AlertFeed` whose ``status`` carries the source state — ``ok``, ``dormant`` (not
configured), or ``unavailable`` (box off / auth failure). It NEVER raises for those states, so the
endpoint can return a clean "unavailable" body instead of a 500. An UNEXPECTED bug is not caught —
it surfaces (R: forensic failures are never silently swallowed).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from .config import WazuhConfig
from .errors import WazuhError, WazuhNotConfiguredError
from .normalize import normalize_alert
from .source import WazuhSource

# Feed status vocabulary. ``ok`` — alerts returned; ``dormant`` — source not configured;
# ``unavailable`` — configured but the Indexer could not be read (unreachable / auth failure).
STATUS_OK = "ok"
STATUS_DORMANT = "dormant"
STATUS_UNAVAILABLE = "unavailable"


@dataclass(frozen=True)
class AlertFeed:
    """A recent-alerts feed plus its source state.

    ``status`` is one of ``ok`` / ``dormant`` / ``unavailable``. ``alerts`` is the normalized,
    newest-first list (empty unless ``ok``). ``configured`` mirrors :attr:`WazuhConfig.configured`.
    ``detail`` is a short human note for the dormant/unavailable cases (never leaks a credential).
    """

    status: str
    configured: bool
    alerts: tuple[dict[str, Any], ...] = field(default_factory=tuple)
    detail: str | None = None


class WazuhModule:
    """Read-only alert feed: fetch recent Wazuh alerts, normalized, with graceful degradation."""

    def __init__(self, config: WazuhConfig, *, source: WazuhSource | None = None) -> None:
        self._config = config
        # The source is built lazily (needs no network deps) unless injected (tests).
        self._source = source

    @property
    def configured(self) -> bool:
        """True iff the Wazuh source is configured (else the feed is dormant)."""
        return self._config.configured

    def fetch_recent(
        self,
        *,
        limit: int | None = None,
        min_level: int | None = None,
        agent: str | None = None,
        since: datetime | None = None,
        until: datetime | None = None,
    ) -> AlertFeed:
        """Fetch recent alerts (newest first), normalized, honouring the optional filters.

        Degrades cleanly: an unconfigured source returns a ``dormant`` feed WITHOUT any network
        call; an unreachable Indexer or auth failure returns an ``unavailable`` feed — never a raise
        for those states. Only an unexpected bug propagates.
        """
        if not self._config.configured:
            return AlertFeed(
                status=STATUS_DORMANT,
                configured=False,
                detail=(
                    "Wazuh source not configured — set WAZUH_URL / WAZUH_USER / WAZUH_PASSWORD"
                ),
            )
        size = self._resolve_size(limit)
        source = self._source or WazuhSource(self._config)
        try:
            hits = source.search(
                size=size, min_level=min_level, agent=agent, since=since, until=until
            )
        except WazuhNotConfiguredError:
            # Defensive: configured() was true above, but keep the dormant contract if it changes.
            return AlertFeed(status=STATUS_DORMANT, configured=False)
        except WazuhError as exc:
            return AlertFeed(status=STATUS_UNAVAILABLE, configured=True, detail=str(exc))
        alerts = tuple(normalize_alert(hit) for hit in hits)
        return AlertFeed(status=STATUS_OK, configured=True, alerts=alerts)

    def _resolve_size(self, limit: int | None) -> int:
        """Clamp the requested limit into ``[1, max_size]``; default when unset."""
        if limit is None:
            return self._config.default_size
        return max(1, min(limit, self._config.max_size))


def build_module() -> WazuhModule:
    """Zero-argument factory: a Wazuh alert feed built from the environment (R7)."""
    return WazuhModule(WazuhConfig.from_env())
