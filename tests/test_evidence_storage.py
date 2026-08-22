"""Tests for core.evidence.storage against a REAL MinIO object-lock bucket.

A mocked object-lock proves nothing about object-lock, so these exercise the
live WORM guarantees: immutability of stored versions, deletion denial, verified
retrieval, and fail-loud provisioning.
"""

from __future__ import annotations

import hashlib
import io
import uuid
from datetime import UTC, datetime, timedelta

import pytest
from minio.commonconfig import COMPLIANCE, GOVERNANCE
from minio.error import S3Error
from minio.objectlockconfig import DAYS, ObjectLockConfig
from minio.retention import Retention

from core.cases.models import Case
from core.db.models import Evidence
from core.evidence.errors import (
    EvidenceIntegrityError,
    EvidenceNotFoundError,
    EvidenceStoreMisconfigured,
)
from core.evidence.storage import EvidenceStore


def _new_case(session_factory) -> int:
    with session_factory.begin() as session:
        case = Case(
            case_number=f"CASE-{uuid.uuid4().hex[:12]}",
            title="storage test",
            classification="restricted",
            opened_at=datetime.now(UTC),
            opened_by="tester",
        )
        session.add(case)
        session.flush()
        return case.id


def _insert_evidence(
    session_factory, *, case_id, sha256, storage_uri, storage_version_id=None, filename="ev.bin"
) -> int:
    with session_factory.begin() as session:
        evidence = Evidence(
            case_id=case_id,
            original_filename=filename,
            evidence_type="blob",
            sha256=sha256,
            size_bytes=1,
            storage_uri=storage_uri,
            storage_version_id=storage_version_id,
            acquired_at=datetime.now(UTC),
            acquired_at_original_tz="UTC",
            acquired_by="tester",
        )
        session.add(evidence)
        session.flush()
        return evidence.id


def _unique_bytes(prefix: bytes) -> bytes:
    return prefix + uuid.uuid4().bytes


def test_provision_twice_is_noop(make_store):
    store = make_store()  # provisions once
    store.provision()  # again — must be a no-op, not an error


def test_provision_against_non_locked_bucket_fails_loudly(make_store, raw_minio, minio_config):
    name = f"{minio_config.bucket}-nolock-{uuid.uuid4().hex[:8]}"
    raw_minio.make_bucket(name)  # deliberately WITHOUT object-lock
    store = make_store(bucket=name, provision=False)
    with pytest.raises(EvidenceStoreMisconfigured):
        store.provision()


def test_store_then_get_verified_copy_returns_matching_bytes(
    evidence_store, committing_session_factory, tmp_path
):
    content = _unique_bytes(b"evidence-")
    src = tmp_path / "src.bin"
    src.write_bytes(content)
    stored = evidence_store.store_original(src)
    sha = hashlib.sha256(content).hexdigest()
    case_id = _new_case(committing_session_factory)
    ev_id = _insert_evidence(
        committing_session_factory,
        case_id=case_id,
        sha256=sha,
        storage_uri=stored.storage_uri,
        storage_version_id=stored.version_id,
        filename="orig.bin",
    )

    workdir = tmp_path / "wd"
    copy = evidence_store.get_verified_copy(ev_id, workdir)
    assert copy.parent == workdir
    assert copy.read_bytes() == content


def test_pinned_version_survives_a_new_version_being_written(
    evidence_store, raw_minio, committing_session_factory, tmp_path
):
    # Acquire the object and pin its version.
    content = _unique_bytes(b"acquired-")
    src = tmp_path / "s.bin"
    src.write_bytes(content)
    stored = evidence_store.store_original(src)
    sha = hashlib.sha256(content).hexdigest()
    case_id = _new_case(committing_session_factory)
    ev_id = _insert_evidence(
        committing_session_factory,
        case_id=case_id,
        sha256=sha,
        storage_uri=stored.storage_uri,
        storage_version_id=stored.version_id,
    )

    # Attacker pushes a new version with different bytes; it becomes CURRENT.
    tampered = _unique_bytes(b"EVIL-")
    until = datetime.now(UTC) + timedelta(days=1)
    raw_minio.put_object(
        evidence_store.bucket,
        sha,
        io.BytesIO(tampered),
        len(tampered),
        retention=Retention(COMPLIANCE, until),
    )

    # Retrieval pins to the acquired version — the tampering version is never reached.
    copy = evidence_store.get_verified_copy(ev_id, tmp_path / "wd")
    assert copy.read_bytes() == content


def test_pinned_version_removed_fails_loudly_without_falling_back(
    evidence_store, committing_session_factory, tmp_path
):
    # The pinned version is gone/unknown (simulated by a version id that does not
    # exist). Even though a CURRENT version exists and hashes fine, retrieval must
    # fail rather than silently fall back to it.
    content = _unique_bytes(b"acq-")
    src = tmp_path / "s.bin"
    src.write_bytes(content)
    stored = evidence_store.store_original(src)
    sha = hashlib.sha256(content).hexdigest()
    case_id = _new_case(committing_session_factory)
    ev_id = _insert_evidence(
        committing_session_factory,
        case_id=case_id,
        sha256=sha,
        storage_uri=stored.storage_uri,
        storage_version_id="00000000-dead-beef-0000-000000000000",
    )
    with pytest.raises(EvidenceIntegrityError):
        evidence_store.get_verified_copy(ev_id, tmp_path / "wd")


def test_hash_mismatch_on_pinned_version_raises(
    evidence_store, committing_session_factory, tmp_path
):
    # The pinned version is retrievable but its bytes do not match the recorded
    # hash (recorded sha is wrong): verification must fail.
    content = _unique_bytes(b"acq-")
    src = tmp_path / "s.bin"
    src.write_bytes(content)
    stored = evidence_store.store_original(src)
    case_id = _new_case(committing_session_factory)
    ev_id = _insert_evidence(
        committing_session_factory,
        case_id=case_id,
        sha256="0" * 64,  # deliberately wrong recorded hash
        storage_uri=stored.storage_uri,
        storage_version_id=stored.version_id,
    )
    with pytest.raises(EvidenceIntegrityError):
        evidence_store.get_verified_copy(ev_id, tmp_path / "wd")


def test_overwriting_stored_object_cannot_alter_locked_version(evidence_store, raw_minio, tmp_path):
    content = _unique_bytes(b"orig-")
    src = tmp_path / "o.bin"
    src.write_bytes(content)
    evidence_store.store_original(src)
    key = hashlib.sha256(content).hexdigest()
    bucket = evidence_store.bucket
    original_version = raw_minio.stat_object(bucket, key).version_id

    # A new PUT creates a new version but must not overwrite the locked original.
    new = _unique_bytes(b"NEW-")
    until = datetime.now(UTC) + timedelta(days=1)
    raw_minio.put_object(
        bucket, key, io.BytesIO(new), len(new), retention=Retention(COMPLIANCE, until)
    )
    response = raw_minio.get_object(bucket, key, version_id=original_version)
    try:
        assert response.read() == content  # locked version is byte-identical
    finally:
        response.close()
        response.release_conn()
    # And the locked version cannot be removed to make room for a replacement.
    with pytest.raises(S3Error):
        raw_minio.remove_object(bucket, key, version_id=original_version)


def test_deleting_stored_object_fails_including_with_version_id(
    evidence_store, raw_minio, tmp_path
):
    content = _unique_bytes(b"del-")
    src = tmp_path / "d.bin"
    src.write_bytes(content)
    evidence_store.store_original(src)
    key = hashlib.sha256(content).hexdigest()
    bucket = evidence_store.bucket
    version = raw_minio.stat_object(bucket, key).version_id

    # Explicit version-id delete of a locked version is denied.
    with pytest.raises(S3Error):
        raw_minio.remove_object(bucket, key, version_id=version)

    # A plain delete only adds a delete marker; the locked version is retained.
    raw_minio.remove_object(bucket, key)
    response = raw_minio.get_object(bucket, key, version_id=version)
    try:
        assert response.read() == content
    finally:
        response.close()
        response.release_conn()


def test_get_verified_copy_unknown_evidence_raises(evidence_store, tmp_path):
    with pytest.raises(EvidenceNotFoundError):
        evidence_store.get_verified_copy(9_999_999, tmp_path / "wd")


def test_get_verified_copy_null_storage_version_raises(
    evidence_store, committing_session_factory, tmp_path
):
    # A real, retrievable object exists and its bytes hash fine — but the evidence
    # row has no pinned storage_version_id. Retrieval must refuse rather than fall
    # back to the current object version (unpinned retrieval is unreachable, R2).
    content = _unique_bytes(b"unpinned-")
    src = tmp_path / "u.bin"
    src.write_bytes(content)
    stored = evidence_store.store_original(src)
    sha = hashlib.sha256(content).hexdigest()
    case_id = _new_case(committing_session_factory)
    ev_id = _insert_evidence(
        committing_session_factory,
        case_id=case_id,
        sha256=sha,
        storage_uri=stored.storage_uri,
        storage_version_id=None,  # NULL pin
    )
    with pytest.raises(EvidenceIntegrityError):
        evidence_store.get_verified_copy(ev_id, tmp_path / "wd")


def test_provision_against_governance_locked_bucket_fails(make_store, raw_minio, minio_config):
    # Object-lock is present but GOVERNANCE (bypassable) — weaker than COMPLIANCE.
    name = f"{minio_config.bucket}-gov-{uuid.uuid4().hex[:8]}"
    raw_minio.make_bucket(name, object_lock=True)
    raw_minio.set_object_lock_config(name, ObjectLockConfig(GOVERNANCE, 1, DAYS))
    store = make_store(bucket=name, provision=False)
    with pytest.raises(EvidenceStoreMisconfigured):
        store.provision()


def test_from_env_builds_store_with_env_bucket(committing_session_factory, minio_config):
    store = EvidenceStore.from_env(committing_session_factory)
    assert store.bucket == minio_config.bucket


def test_get_verified_copy_rejects_non_s3_uri(evidence_store, committing_session_factory, tmp_path):
    case_id = _new_case(committing_session_factory)
    ev_id = _insert_evidence(
        committing_session_factory, case_id=case_id, sha256="0" * 64, storage_uri="file:///etc/x"
    )
    with pytest.raises(EvidenceIntegrityError):
        evidence_store.get_verified_copy(ev_id, tmp_path / "wd")


def test_get_verified_copy_rejects_malformed_s3_uri(
    evidence_store, committing_session_factory, tmp_path
):
    case_id = _new_case(committing_session_factory)
    ev_id = _insert_evidence(
        committing_session_factory, case_id=case_id, sha256="0" * 64, storage_uri="s3://bucketonly"
    )
    with pytest.raises(EvidenceIntegrityError):
        evidence_store.get_verified_copy(ev_id, tmp_path / "wd")
