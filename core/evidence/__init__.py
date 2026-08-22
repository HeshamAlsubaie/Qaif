"""Evidence Core (Layer 2): hashing, WORM storage, and chain of custody.

The public surface for ingesting evidence with forensic integrity (R1/R2/R10).
"""

from __future__ import annotations

from .config import MinioConfig
from .errors import (
    EvidenceConfigError,
    EvidenceError,
    EvidenceIntegrityError,
    EvidenceNotFoundError,
    EvidenceStoreMisconfigured,
)
from .hashing import CHUNK_SIZE, FileDigests, hash_file, sha256_file
from .ingest import (
    EvidenceAcquired,
    EvidenceIngestor,
    IngestResult,
)
from .models import ChainOfCustody, CustodyAction
from .storage import EvidenceStore, StoredObject, client_from_config

__all__ = [
    "CHUNK_SIZE",
    "ChainOfCustody",
    "CustodyAction",
    "EvidenceAcquired",
    "EvidenceConfigError",
    "EvidenceError",
    "EvidenceIngestor",
    "EvidenceIntegrityError",
    "EvidenceNotFoundError",
    "EvidenceStore",
    "EvidenceStoreMisconfigured",
    "FileDigests",
    "IngestResult",
    "MinioConfig",
    "StoredObject",
    "client_from_config",
    "hash_file",
    "sha256_file",
]
