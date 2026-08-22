"""Tests for core.evidence.config — env-only configuration (R7).

Values here are generated at runtime, never hardcoded, so no real (or fake)
credential/endpoint/bucket literal lives in the test.
"""

from __future__ import annotations

import uuid

import pytest

from core.evidence.config import MinioConfig
from core.evidence.errors import EvidenceConfigError

_VARS = (
    "MINIO_ENDPOINT",
    "MINIO_ACCESS_KEY",
    "MINIO_SECRET_KEY",
    "MINIO_BUCKET",
    "MINIO_SECURE",
    "MINIO_REGION",
    "WORM_RETENTION_DAYS",
)


def _token() -> str:
    return uuid.uuid4().hex


def _set_all(monkeypatch, **overrides):
    values = {
        "MINIO_ENDPOINT": f"{_token()}:9000",
        "MINIO_ACCESS_KEY": _token(),
        "MINIO_SECRET_KEY": _token(),
        "MINIO_BUCKET": f"b-{_token()[:8]}",
        "MINIO_SECURE": "false",
        "MINIO_REGION": f"r-{_token()[:6]}",
        "WORM_RETENTION_DAYS": "1",
    }
    values.update(overrides)
    for name in _VARS:
        monkeypatch.delenv(name, raising=False)
        if name in values and values[name] is not None:
            monkeypatch.setenv(name, values[name])


def test_from_env_reads_all_values(monkeypatch):
    endpoint = f"{_token()}:9000"
    bucket = f"b-{_token()[:8]}"
    _set_all(monkeypatch, MINIO_ENDPOINT=endpoint, MINIO_BUCKET=bucket)
    config = MinioConfig.from_env()
    assert config.endpoint == endpoint
    assert config.bucket == bucket
    assert config.retention_days == 1
    assert config.secure is False


@pytest.mark.parametrize("missing", ["MINIO_ENDPOINT", "MINIO_ACCESS_KEY", "MINIO_BUCKET"])
def test_missing_required_var_raises(monkeypatch, missing):
    _set_all(monkeypatch)
    monkeypatch.delenv(missing, raising=False)
    with pytest.raises(EvidenceConfigError, match=missing):
        MinioConfig.from_env()


@pytest.mark.parametrize("value", ["true", "1", "YES", "on"])
def test_secure_truthy_values(monkeypatch, value):
    _set_all(monkeypatch, MINIO_SECURE=value)
    assert MinioConfig.from_env().secure is True


def test_secure_defaults_false_when_unset(monkeypatch):
    _set_all(monkeypatch, MINIO_SECURE=None)
    assert MinioConfig.from_env().secure is False


def test_non_integer_retention_rejected(monkeypatch):
    _set_all(monkeypatch, WORM_RETENTION_DAYS="not-a-number")
    with pytest.raises(EvidenceConfigError, match="WORM_RETENTION_DAYS"):
        MinioConfig.from_env()


def test_zero_retention_rejected(monkeypatch):
    _set_all(monkeypatch, WORM_RETENTION_DAYS="0")
    with pytest.raises(EvidenceConfigError, match="WORM_RETENTION_DAYS"):
        MinioConfig.from_env()


def test_region_optional(monkeypatch):
    _set_all(monkeypatch, MINIO_REGION=None)
    assert MinioConfig.from_env().region is None
