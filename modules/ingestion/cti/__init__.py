"""CTI ingestion module (Layer 1): match/enrich case evidence against threat intel.

``module_id = "ingestion.cti"``, ``output_type = "confirmed"``. Two modes with a
hard boundary: INGEST (:meth:`CtiModule.analyze`) emits case-observed entities;
ENRICHMENT (:meth:`CtiModule.enrich`) attaches context to an existing entity and
can never add a node or edge. STIX 2.1 is the read-only interchange format; it is
never a stored entity type.
"""

from __future__ import annotations

from .config import CtiConfig
from .errors import CtiConfigError, CtiError, CtiSourceError
from .module import CtiModule, EnrichmentResult, build_module
from .sources import (
    CachingSource,
    CtiSource,
    MispSource,
    OpenCtiSource,
    build_sources,
)

__all__ = [
    "CachingSource",
    "CtiConfig",
    "CtiConfigError",
    "CtiError",
    "CtiModule",
    "CtiSource",
    "CtiSourceError",
    "EnrichmentResult",
    "MispSource",
    "OpenCtiSource",
    "build_module",
    "build_sources",
]
