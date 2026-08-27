"""Configuration for the keyword-collection fan-out orchestrator.

This module builds NO API client of its own — it fans a keyword out to the source backends
QAIF already owns (Ransomware.live, OTX, MalwareBazaar) and merges the hits. Its configuration
is therefore just the confidence a keyword lead carries and the per-source result caps; the
endpoints, keys, rate-limiters and caches all live in — and are read from — the reused modules'
own configs (``DarkwebConfig``, ``OsintConfig``, ``ClassifierConfig``), never duplicated here.

``hit_confidence`` is deliberately low and single-valued: a keyword match is a weak LEAD, not
confirmed relevance, so every emitted entity/relationship/finding carries this one conservative
score (R4). The caps bound how many hits a single source can contribute to one collection so a
noisy keyword cannot flood the case graph.
"""

from __future__ import annotations

import os
from dataclasses import dataclass

# MalwareBazaar's get_siginfo accepts a limit up to 1000; 100 is a safe, generous default that
# every tier honours. OTX /search/pulses paginates; 50 is one page of leads.
DEFAULT_MALWAREBAZAAR_SEARCH_LIMIT = 100
DEFAULT_OTX_SEARCH_LIMIT = 50
DEFAULT_MAX_HITS_PER_SOURCE = 50


@dataclass(frozen=True)
class KeywordCollectionConfig:
    """Runtime configuration for the keyword fan-out.

    * ``hit_confidence`` — the single conservative confidence every lead carries (a keyword
      match is not proof of relevance; ``[0, 1]``, enforced at construction).
    * ``max_hits_per_source`` — cap on hits merged from any one source (flood protection).
    * ``malwarebazaar_search_limit`` / ``otx_search_limit`` — per-source query limits passed to
      the reused search seams.
    """

    hit_confidence: float = 0.4
    max_hits_per_source: int = DEFAULT_MAX_HITS_PER_SOURCE
    malwarebazaar_search_limit: int = DEFAULT_MALWAREBAZAAR_SEARCH_LIMIT
    otx_search_limit: int = DEFAULT_OTX_SEARCH_LIMIT

    def __post_init__(self) -> None:
        """Reject an incoherent configuration loudly at construction."""
        if not 0.0 <= self.hit_confidence <= 1.0:
            raise ValueError(f"hit_confidence must be within [0, 1]; got {self.hit_confidence}")
        for name in ("max_hits_per_source", "malwarebazaar_search_limit", "otx_search_limit"):
            value = getattr(self, name)
            if value < 1:
                raise ValueError(f"{name} must be >= 1; got {value}")

    @classmethod
    def from_env(cls) -> KeywordCollectionConfig:
        """Build config from the environment (R7). Source endpoints/keys come from the reused
        modules' own configs, not from here."""
        return cls(
            hit_confidence=float(os.environ.get("KEYWORD_COLLECTION_HIT_CONFIDENCE", "0.4")),
            max_hits_per_source=int(
                os.environ.get("KEYWORD_COLLECTION_MAX_HITS", str(DEFAULT_MAX_HITS_PER_SOURCE))
            ),
            malwarebazaar_search_limit=int(
                os.environ.get(
                    "KEYWORD_COLLECTION_MB_LIMIT", str(DEFAULT_MALWAREBAZAAR_SEARCH_LIMIT)
                )
            ),
            otx_search_limit=int(
                os.environ.get("KEYWORD_COLLECTION_OTX_LIMIT", str(DEFAULT_OTX_SEARCH_LIMIT))
            ),
        )
