"""Configuration for the darkweb module: feed egress, isolation, and the flags.

FEEDS ONLY (Q4). The default source is an aggregated leak feed
(ransomware.live-style) that needs no key. Direct onion access is a config flag
that is *rejected*, not honoured — this build does not implement it.

``allowed_hosts`` is the network-isolation allowlist: the feed client will reach
only these hosts and nothing else, so it can never be pointed at the evidence
store. It deliberately does not (and must not) contain the MinIO/evidence host.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field

# The default aggregated feed (no key required) and the hosts the egress may reach.
DEFAULT_FEED_BASE_URL = "https://api.ransomware.live"
DEFAULT_ALLOWED_HOSTS: frozenset[str] = frozenset(
    {"api.ransomware.live", "data.ransomware.live", "www.ransomware.live", "ransomware.live"}
)

_TRUTHY = frozenset({"1", "true", "yes", "on"})


@dataclass(frozen=True)
class DarkwebConfig:
    """Runtime configuration for :class:`~modules.ingestion.darkweb.module.DarkwebModule`.

    * ``feed_base_url`` / ``allowed_hosts`` — the read-only feed egress. The
      evidence-store host is never in the allowlist (network isolation).
    * ``direct_onion_access`` — if True the module RAISES; this build is feeds-only.
    * ``default_confidence`` — every emitted item is probabilistic (R4); the feed
      does not supply a confidence, so a conservative default is assigned.
    * ``api_key`` — optional; the default source needs none.
    """

    feed_base_url: str = DEFAULT_FEED_BASE_URL
    allowed_hosts: frozenset[str] = field(default_factory=lambda: DEFAULT_ALLOWED_HOSTS)
    direct_onion_access: bool = False
    legal_authorization: str | None = None
    default_confidence: float = 0.5
    timeout_seconds: float = 30.0
    api_key: str | None = None

    @classmethod
    def from_env(cls) -> DarkwebConfig:
        """Build config from the environment (R7). Direct-access flag is read but
        only ever leads to a raise; it is never a way to silently enable access."""
        return cls(
            feed_base_url=os.environ.get("DARKWEB_FEED_URL") or DEFAULT_FEED_BASE_URL,
            direct_onion_access=os.environ.get("DARKWEB_DIRECT_ONION", "").strip().lower()
            in _TRUTHY,
            legal_authorization=os.environ.get("DARKWEB_LEGAL_AUTHORIZATION") or None,
            default_confidence=float(os.environ.get("DARKWEB_DEFAULT_CONFIDENCE", "0.5")),
            timeout_seconds=float(os.environ.get("DARKWEB_TIMEOUT", "30")),
            api_key=os.environ.get("DARKWEB_API_KEY") or None,
        )
