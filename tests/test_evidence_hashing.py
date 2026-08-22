"""Tests for core.evidence.hashing — streaming, constant-memory file hashing."""

from __future__ import annotations

import hashlib
import tracemalloc

import pytest

from core.evidence.hashing import CHUNK_SIZE, FileDigests, hash_file, sha256_file


def test_sha256_matches_hashlib(tmp_path):
    data = b"the quick brown fox" * 1000
    f = tmp_path / "a.bin"
    f.write_bytes(data)
    assert sha256_file(f) == hashlib.sha256(data).hexdigest()


def test_empty_file_hashes(tmp_path):
    f = tmp_path / "empty.bin"
    f.write_bytes(b"")
    assert sha256_file(f) == hashlib.sha256(b"").hexdigest()


def test_md5_absent_by_default(tmp_path):
    f = tmp_path / "a.bin"
    f.write_bytes(b"abc")
    digests = hash_file(f)
    assert isinstance(digests, FileDigests)
    assert digests.md5_non_authoritative is None


def test_md5_present_and_labelled_when_requested(tmp_path):
    data = b"abc" * 100
    f = tmp_path / "a.bin"
    f.write_bytes(data)
    digests = hash_file(f, compute_md5_non_authoritative=True)
    # The field name itself carries the non-authoritative warning.
    assert "md5_non_authoritative" in FileDigests.__dataclass_fields__
    assert digests.md5_non_authoritative == hashlib.md5(data).hexdigest()
    assert digests.sha256 == hashlib.sha256(data).hexdigest()


def test_hash_is_chunk_size_invariant(tmp_path):
    data = b"x" * (3 * 1024 + 7)  # not a chunk multiple
    f = tmp_path / "a.bin"
    f.write_bytes(data)
    expected = hashlib.sha256(data).hexdigest()
    assert sha256_file(f, chunk_size=1) == expected
    assert sha256_file(f, chunk_size=512) == expected
    assert sha256_file(f, chunk_size=CHUNK_SIZE) == expected


def test_zero_chunk_size_rejected(tmp_path):
    f = tmp_path / "a.bin"
    f.write_bytes(b"abc")
    with pytest.raises(ValueError, match="chunk_size"):
        hash_file(f, chunk_size=0)


def test_two_gb_file_hashes_with_constant_memory(tmp_path):
    """A 2 GB file hashes without loading it whole — peak allocation stays bounded.

    The file is created sparse (``truncate``) so it costs ~no disk, and deleted
    in teardown. ``tracemalloc`` peak proves the reader never buffered the whole
    file: chunked reading keeps peak near the chunk size, whereas ``f.read()``
    would spike to ~2 GB.
    """
    size = 2 * 1024**3
    big = tmp_path / "big.bin"
    with big.open("wb") as handle:
        handle.truncate(size)  # sparse: no 2 GB of disk written
    try:
        assert big.stat().st_size == size
        tracemalloc.start()
        try:
            digest = sha256_file(big)  # default 1 MiB chunks
            _, peak = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()
        assert len(digest) == 64
        # Bounded far below the 2 GB file size — proves constant memory.
        assert peak < 32 * 1024**2, f"peak allocation {peak} bytes is not bounded"
    finally:
        big.unlink(missing_ok=True)
