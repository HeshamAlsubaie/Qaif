"""Malware-classification analysis module (Layer 3): ``analysis.classifier``, probabilistic.

Reputation + family-label AGGREGATION, never a trained classifier. It looks a file hash up
in two named threat-intel sources — abuse.ch MalwareBazaar (``get_info``) and VirusTotal
(``GET /files/<hash>``) — and reports what they already say: detection counts and the
malware-family labels they already assign. It builds no model and predicts no family for an
unknown sample; a hash unknown to a source is an explicit finding, never a silent guess.

Output is probabilistic (R4): a ``FileHash`` entity, ``MalwareFamily`` entities (each
carrying WHICH source assigned the label and on what basis — a family label with no source
cannot be emitted), and ``FileHash --CLASSIFIED_AS--> MalwareFamily`` relationships, every
one carrying a confidence derived from source agreement. Vendor family naming is not
standardized across vendors (Emotet vs Geodo), so the module reports what each source
literally said and records that non-standardization as a limitation rather than
canonicalizing aliases.
"""

from __future__ import annotations

from .config import ClassifierConfig
from .errors import (
    ClassifierError,
    ClassifierReferenceError,
    DataSourceError,
    RateLimitedError,
)
from .ipv4 import pin_ipv4
from .module import ClassifierModule, ClassifyRequest, build_module
from .sources import (
    CachingReputationSource,
    MalwareBazaarSearchResult,
    MalwareBazaarSource,
    ReputationSource,
    SourceFamily,
    SourceReport,
    VirusTotalSource,
    report_from_dict,
    report_to_dict,
)

__all__ = [
    "CachingReputationSource",
    "ClassifierConfig",
    "ClassifierError",
    "ClassifierModule",
    "ClassifierReferenceError",
    "ClassifyRequest",
    "DataSourceError",
    "MalwareBazaarSearchResult",
    "MalwareBazaarSource",
    "RateLimitedError",
    "ReputationSource",
    "SourceFamily",
    "SourceReport",
    "VirusTotalSource",
    "build_module",
    "pin_ipv4",
    "report_from_dict",
    "report_to_dict",
]
