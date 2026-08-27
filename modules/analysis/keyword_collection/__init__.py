"""Keyword-collection module (Layer 3 orchestrator): ``analysis.keyword_collection``, probabilistic.

A FAN-OUT ORCHESTRATOR (unit C3). Given a keyword, it queries the QAIF connectors that support
keyword search — Ransomware.live (darkweb static mirror), OTX ``/search/pulses``, MalwareBazaar
``get_siginfo`` — merges their hits into ONE collection under ONE custody record (the single input
``evidence_id``), and emits the results as probabilistic LEADS that join the case graph.

It does NOT touch the open web: it reuses existing keyed backends (their HTTP clients,
rate-limiters, caches, IPv4 pins, and field mappings) and writes no API client of its own. The two
connectors QAIF has that are not keyword-searchable on the current free tier — VirusTotal and
Shodan — are recorded as explicit excluded-with-reason findings, never silently skipped. Entities
reuse §5 canonical types (VictimOrg/Alias/MalwareFamily/ThreatActor) so a keyword-sourced node
correlates with the same node seen elsewhere. Output is probabilistic only (R4): a keyword match
is a lead to triage, not confirmed relevance.
"""

from __future__ import annotations

from .config import KeywordCollectionConfig
from .errors import (
    DataSourceError,
    KeywordCollectionError,
    KeywordReferenceError,
)
from .module import KeywordCollectionModule, build_module
from .sources import (
    EXCLUDED_SOURCES,
    EntitySpec,
    KeywordHit,
    KeywordSearchSource,
    MalwareBazaarSearch,
    OtxPulseSearch,
    RansomwareLiveSearch,
    RelationshipSpec,
)

__all__ = [
    "EXCLUDED_SOURCES",
    "DataSourceError",
    "EntitySpec",
    "KeywordCollectionConfig",
    "KeywordCollectionError",
    "KeywordCollectionModule",
    "KeywordHit",
    "KeywordReferenceError",
    "KeywordSearchSource",
    "MalwareBazaarSearch",
    "OtxPulseSearch",
    "RansomwareLiveSearch",
    "RelationshipSpec",
    "build_module",
]
