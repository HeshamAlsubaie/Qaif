"""Evidence Core (Layer 2): hashing, WORM storage, and chain of custody.

The public surface for ingesting evidence with forensic integrity (R1/R2/R10).
"""

from __future__ import annotations

from .config import MinioConfig
from .custody import (
    ChainVerificationReport,
    append_custody_entry,
    canonical_content,
    compute_entry_hash,
    genesis_prev_hash,
    verify_chain,
)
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
from .view import EvidenceView

__all__ = [
    "CHUNK_SIZE",
    "ChainOfCustody",
    "ChainVerificationReport",
    "CustodyAction",
    "EvidenceAcquired",
    "EvidenceConfigError",
    "EvidenceError",
    "EvidenceIngestor",
    "EvidenceIntegrityError",
    "EvidenceNotFoundError",
    "EvidenceStore",
    "EvidenceStoreMisconfigured",
    "EvidenceView",
    "FileDigests",
    "IngestResult",
    "MinioConfig",
    "StoredObject",
    "append_custody_entry",
    "canonical_content",
    "client_from_config",
    "compute_entry_hash",
    "genesis_prev_hash",
    "hash_file",
    "sha256_file",
    "verify_chain",
]
