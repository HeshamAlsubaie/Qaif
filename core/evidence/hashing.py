"""Streaming file hashing with constant memory (R2).

SHA-256 is the authoritative integrity hash. MD5 may be computed alongside for
legacy cross-reference ONLY (e.g. matching third-party tool output); it is
cryptographically broken and is labelled ``non_authoritative`` everywhere it
appears — in the return type, the parameter name, and this docstring — so it can
never be mistaken for an integrity guarantee.

The file is read in fixed-size chunks and never loaded whole, so peak memory is
bounded by ``chunk_size`` regardless of file size — a multi-gigabyte disk image
hashes in the same memory footprint as a small log.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from pathlib import Path

# 1 MiB: large enough to amortize syscall overhead, small enough that peak memory
# stays flat for arbitrarily large files.
CHUNK_SIZE = 1024 * 1024


@dataclass(frozen=True)
class FileDigests:
    """Digests of a file.

    ``sha256`` is authoritative. ``md5_non_authoritative`` is present only when
    explicitly requested and must NEVER be used for integrity decisions — the
    field name carries that warning so a caller cannot use it unknowingly.
    """

    sha256: str
    md5_non_authoritative: str | None = None


def hash_file(
    path: Path | str,
    *,
    compute_md5_non_authoritative: bool = False,
    chunk_size: int = CHUNK_SIZE,
) -> FileDigests:
    """Compute the streaming SHA-256 of *path* (and optionally a legacy MD5).

    Reads *path* in ``chunk_size`` byte chunks; memory use is constant in the
    file size. The file is opened read-only and never modified (R1).

    Set ``compute_md5_non_authoritative=True`` only for legacy cross-reference.
    The returned MD5 is not an integrity guarantee and is labelled as such.
    """
    if chunk_size <= 0:
        raise ValueError("chunk_size must be positive")
    sha256 = hashlib.sha256()
    # MD5 is legacy cross-reference only and non-authoritative (see module docstring).
    md5 = hashlib.md5() if compute_md5_non_authoritative else None
    with Path(path).open("rb") as handle:
        while chunk := handle.read(chunk_size):
            sha256.update(chunk)
            if md5 is not None:
                md5.update(chunk)
    return FileDigests(
        sha256=sha256.hexdigest(),
        md5_non_authoritative=md5.hexdigest() if md5 is not None else None,
    )


def sha256_file(path: Path | str, *, chunk_size: int = CHUNK_SIZE) -> str:
    """Return only the authoritative SHA-256 hex digest of *path*."""
    return hash_file(path, chunk_size=chunk_size).sha256
