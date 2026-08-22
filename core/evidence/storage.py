"""WORM object storage for original evidence (R1/R2).

The evidence bucket is provisioned with object-lock (COMPLIANCE) and versioning
so a stored original can never be modified or deleted for the retention period —
enforced by MinIO, not by application code. Object-lock can only be set at bucket
creation, so provisioning is part of this module and refuses to run against an
existing, unprotected bucket.

Objects are content-addressed by SHA-256, so ``store_original`` is naturally
write-once: the same bytes map to the same key and are never re-uploaded.
``get_verified_copy`` re-hashes on the way out and refuses to return anything
that does not match the recorded hash — every caller receives a verified copy,
never a handle to the original object, and there is no bypass.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path

from minio import Minio
from minio.commonconfig import COMPLIANCE
from minio.datatypes import Object
from minio.error import S3Error
from minio.objectlockconfig import DAYS, ObjectLockConfig
from minio.retention import Retention
from sqlalchemy.orm import Session, sessionmaker

from core.db.models import Evidence

from .config import MinioConfig
from .errors import (
    EvidenceIntegrityError,
    EvidenceNotFoundError,
    EvidenceStoreMisconfigured,
)
from .hashing import sha256_file

# S3 error codes that mean "object is not there" (stat of a missing key).
_MISSING_OBJECT_CODES = frozenset({"NoSuchKey", "NoSuchObject", "NotFound"})
_URI_SCHEME = "s3://"


@dataclass(frozen=True)
class StoredObject:
    """A stored evidence object: its ``s3://`` URI and the exact version pinned."""

    storage_uri: str
    version_id: str


def client_from_config(config: MinioConfig) -> Minio:
    """Construct a MinIO client from *config* (credentials come from env, R7)."""
    return Minio(
        config.endpoint,
        access_key=config.access_key,
        secret_key=config.secret_key,
        secure=config.secure,
        region=config.region,
    )


def _safe_copy_name(original_filename: str, fallback: str) -> str:
    """A path-traversal-safe basename for the verified copy in the workdir."""
    name = Path(original_filename).name.strip()
    return name or fallback


class EvidenceStore:
    """Provisions the WORM bucket and reads/writes original evidence objects."""

    def __init__(
        self,
        client: Minio,
        config: MinioConfig,
        session_factory: sessionmaker[Session],
    ) -> None:
        self._client = client
        self._config = config
        self._session_factory = session_factory

    @classmethod
    def from_env(cls, session_factory: sessionmaker[Session]) -> EvidenceStore:
        """Build a store from environment configuration."""
        config = MinioConfig.from_env()
        return cls(client_from_config(config), config, session_factory)

    @property
    def bucket(self) -> str:
        return self._config.bucket

    # -- provisioning -------------------------------------------------------

    def provision(self) -> None:
        """Ensure the evidence bucket exists and enforces COMPLIANCE object-lock.

        Idempotent: a no-op when the bucket already exists and is correctly
        locked. FAILS LOUDLY (``EvidenceStoreMisconfigured``) if the bucket
        exists without object-lock — that cannot be fixed in place and means the
        store is silently unprotected (R2).
        """
        bucket = self._config.bucket
        if not self._client.bucket_exists(bucket):
            # object_lock=True also enables versioning, a prerequisite for WORM.
            self._client.make_bucket(bucket, location=self._config.region, object_lock=True)
            self._client.set_object_lock_config(
                bucket,
                ObjectLockConfig(COMPLIANCE, self._config.retention_days, DAYS),
            )
            return

        try:
            lock_config = self._client.get_object_lock_config(bucket)
        except S3Error as exc:
            if exc.code == "ObjectLockConfigurationNotFoundError":
                raise EvidenceStoreMisconfigured(
                    f"bucket {bucket!r} exists but has no object-lock configuration; "
                    "object-lock cannot be enabled after creation — recreate the bucket "
                    "with object-lock (R2). Refusing to use an unprotected evidence store."
                ) from exc
            raise
        if lock_config.mode != COMPLIANCE:
            raise EvidenceStoreMisconfigured(
                f"bucket {bucket!r} object-lock mode is {lock_config.mode!r}, expected "
                f"{COMPLIANCE!r}; refusing to use a weaker-than-COMPLIANCE evidence store."
            )

    # -- write --------------------------------------------------------------

    def store_original(self, file_path: Path | str) -> StoredObject:
        """Store *file_path* once under WORM; return its URI and pinned version.

        Content-addressed by SHA-256: identical bytes are stored exactly once and
        never re-uploaded (write-once). The returned ``version_id`` is the exact
        immutable object version — the caller records it so retrieval can pin to
        it. Object-lock retention is applied at write. The source file is only
        read, never modified (R1).
        """
        path = Path(file_path)
        key = sha256_file(path)
        existing = self._stat_or_none(key)
        if existing is not None:
            return StoredObject(self._uri_for_key(key), self._require_version(existing.version_id))
        retain_until = datetime.now(UTC) + timedelta(days=self._config.retention_days)
        result = self._client.fput_object(
            self._config.bucket,
            key,
            str(path),
            content_type="application/octet-stream",
            retention=Retention(COMPLIANCE, retain_until),
        )
        return StoredObject(self._uri_for_key(key), self._require_version(result.version_id))

    # -- read (verified) ----------------------------------------------------

    def get_verified_copy(self, evidence_id: int, workdir: Path | str) -> Path:
        """Download evidence *evidence_id* into *workdir* and return the copy's path.

        Recomputes SHA-256 on the downloaded bytes and compares it to the hash
        recorded at ingest. Raises :class:`EvidenceIntegrityError` on any
        mismatch and never returns an unverified path. The returned path is a
        copy in *workdir*; the original object is never handed out and there is
        no trusted/bypass flag (R1/R2).

        Retrieval is *pinned*: it requires a recorded ``storage_version_id`` and
        fetches exactly that immutable version. A NULL pin raises
        :class:`EvidenceIntegrityError` — there is no fallback to the current
        object version, so an unpinned read is unreachable rather than merely
        unused.
        """
        with self._session_factory() as session:
            evidence = session.get(Evidence, evidence_id)
            if evidence is None:
                raise EvidenceNotFoundError(f"no evidence row with id {evidence_id}")
            expected_sha256 = evidence.sha256
            version_id = evidence.storage_version_id
            bucket, key = self._parse_uri(evidence.storage_uri)
            copy_name = _safe_copy_name(evidence.original_filename, fallback=expected_sha256)

        # A NULL pin means the acquired object version was never recorded. There is
        # no safe object to retrieve — falling back to the CURRENT version could hand
        # back a tampering successor — so unpinned retrieval is unreachable, not a
        # best-effort default. Fail loudly (R2).
        if version_id is None:
            raise EvidenceIntegrityError(
                f"evidence {evidence_id}: storage_version_id is NULL (no acquired version "
                "pinned); refusing unpinned retrieval — there is no verifiable object to "
                "return (R2)"
            )

        destination = Path(workdir)
        destination.mkdir(parents=True, exist_ok=True)
        target = destination / copy_name

        # Retrieve the EXACT acquired version (version_id), never "current". If that
        # immutable version is gone, fail loudly — do NOT fall back to current, which
        # could be a tampering successor.
        try:
            self._client.fget_object(bucket, key, str(target), version_id=version_id)
        except S3Error as exc:
            raise EvidenceIntegrityError(
                f"evidence {evidence_id}: acquired object version {version_id!r} is not "
                f"retrievable ({exc.code}); refusing to fall back to the current version (R2)"
            ) from exc

        actual_sha256 = sha256_file(target)
        if actual_sha256 != expected_sha256:
            target.unlink(missing_ok=True)
            raise EvidenceIntegrityError(
                f"evidence {evidence_id}: recomputed SHA-256 {actual_sha256} does not "
                f"match recorded {expected_sha256} — stored object failed verification (R2)"
            )
        return target

    # -- helpers ------------------------------------------------------------

    def _stat_or_none(self, key: str) -> Object | None:
        try:
            return self._client.stat_object(self._config.bucket, key)
        except S3Error as exc:
            if exc.code in _MISSING_OBJECT_CODES:
                return None
            raise

    def _require_version(self, version_id: str | None) -> str:
        if not version_id:
            raise EvidenceStoreMisconfigured(
                f"bucket {self._config.bucket!r} returned no version id; versioning must be "
                "enabled for WORM (it is with object-lock)."
            )
        return version_id

    def _uri_for_key(self, key: str) -> str:
        return f"{_URI_SCHEME}{self._config.bucket}/{key}"

    def _parse_uri(self, storage_uri: str) -> tuple[str, str]:
        if not storage_uri.startswith(_URI_SCHEME):
            raise EvidenceIntegrityError(f"unrecognized storage_uri {storage_uri!r}")
        bucket, _, key = storage_uri[len(_URI_SCHEME) :].partition("/")
        if not bucket or not key:
            raise EvidenceIntegrityError(f"malformed storage_uri {storage_uri!r}")
        return bucket, key
