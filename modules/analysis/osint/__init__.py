"""Passive-OSINT enrichment module (Layer 3): ``analysis.osint``, probabilistic.

Given an indicator (an IP or a domain), it asks four PASSIVE threat-intel sources what they
already know about it — Shodan (host/DNS), AlienVault OTX (pulses), AbuseIPDB (/check) and
IPQualityScore — and aggregates the answers into enrichment: anonymizer status (vpn/proxy/tor),
reputation (abuse/fraud scores), exposed services, and threat-intel associations. It actively
probes nothing (R9): every source is a lookup against data the service already collected, and no
scan/report/submit endpoint is ever called.

Output is probabilistic (R4): an IP/Domain entity, MalwareFamily entities (each naming the OTX
pulse that asserted them), and RESOLVED_TO / ASSOCIATED_WITH relationships, every one carrying a
confidence. The headline signal — anonymizer status — is scored by source agreement (two sources
agree → higher; one → lower; they contradict → both recorded with the contradiction as a
limitation), the same confidence-from-agreement pattern the classifier uses. A source with no
data is an explicit finding, never a silent gap, and every inference is about the indicator,
never a person.
"""

from __future__ import annotations

from .config import OsintConfig
from .errors import (
    DataSourceError,
    OsintError,
    OsintReferenceError,
    RateLimitedError,
)
from .module import OsintModule, OsintRequest, build_module
from .redact import redact_secrets
from .sources import (
    AbuseIpdbSource,
    AnonymizerAssertion,
    CachingOsintSource,
    ExposedService,
    IpQualityScoreSource,
    OsintObservation,
    OsintSource,
    OtxPulseHit,
    OtxSource,
    ReputationSignal,
    ShodanSource,
    ThreatAssociation,
    observation_from_dict,
    observation_to_dict,
)

__all__ = [
    "AbuseIpdbSource",
    "AnonymizerAssertion",
    "CachingOsintSource",
    "DataSourceError",
    "ExposedService",
    "IpQualityScoreSource",
    "OsintConfig",
    "OsintError",
    "OsintModule",
    "OsintObservation",
    "OsintReferenceError",
    "OsintRequest",
    "OsintSource",
    "OtxPulseHit",
    "OtxSource",
    "RateLimitedError",
    "ReputationSignal",
    "ShodanSource",
    "ThreatAssociation",
    "build_module",
    "observation_from_dict",
    "observation_to_dict",
    "redact_secrets",
]
