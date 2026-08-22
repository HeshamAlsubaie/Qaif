"""Object-store configuration, sourced from environment variables only (R7).

No endpoint, credential, or bucket-name literal appears here — every value is
read from the environment. ``.env`` for dev, secret manager for runtime.
"""

from __future__ import annotations

import os
from dataclasses import dataclass

from .errors import EvidenceConfigError

# Environment variable names (names are not secrets; values never live in source).
_ENDPOINT = "MINIO_ENDPOINT"
# The env-var NAME to read, not a credential — the value is only ever in the env.
_ACCESS_KEY = "MINIO_ACCESS_KEY"  # pragma: allowlist secret
_SECRET_KEY = "MINIO_SECRET_KEY"  # pragma: allowlist secret
_BUCKET = "MINIO_BUCKET"
_SECURE = "MINIO_SECURE"
_REGION = "MINIO_REGION"
_RETENTION_DAYS = "WORM_RETENTION_DAYS"

_TRUTHY = frozenset({"1", "true", "yes", "on"})


def _require(name: str) -> str:
    value = os.environ.get(name)
    if not value:
        raise EvidenceConfigError(f"required environment variable {name} is unset (R7)")
    return value


@dataclass(frozen=True)
class MinioConfig:
    """Resolved MinIO settings for the evidence store."""

    endpoint: str
    access_key: str
    secret_key: str
    bucket: str
    retention_days: int
    secure: bool = False
    region: str | None = None

    @classmethod
    def from_env(cls) -> MinioConfig:
        """Build config from the environment, failing loudly on missing values."""
        raw_days = _require(_RETENTION_DAYS)
        try:
            retention_days = int(raw_days)
        except ValueError as exc:
            raise EvidenceConfigError(
                f"{_RETENTION_DAYS} must be an integer, got {raw_days!r}"
            ) from exc
        if retention_days < 1:
            raise EvidenceConfigError(f"{_RETENTION_DAYS} must be >= 1 day, got {retention_days}")
        region = os.environ.get(_REGION) or None
        return cls(
            endpoint=_require(_ENDPOINT),
            access_key=_require(_ACCESS_KEY),
            secret_key=_require(_SECRET_KEY),
            bucket=_require(_BUCKET),
            retention_days=retention_days,
            secure=os.environ.get(_SECURE, "").strip().lower() in _TRUTHY,
            region=region,
        )
