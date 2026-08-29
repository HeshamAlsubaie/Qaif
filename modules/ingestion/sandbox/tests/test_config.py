"""Unit tests for TriageConfig: the private-endpoint pivot, validation, and env loading."""

from __future__ import annotations

import pytest

from modules.ingestion.sandbox import TriageConfig


def test_public_is_refuse_by_default_posture() -> None:
    cfg = TriageConfig()
    assert cfg.private_configured is False
    assert (
        cfg.submit_base_url == cfg.base_url
    )  # submit target is the public host until private is set


def test_private_endpoint_pivots_submit_target() -> None:
    cfg = TriageConfig(private_base_url="https://private.tria.ge/api/v0")
    assert cfg.private_configured is True
    assert cfg.submit_base_url == "https://private.tria.ge/api/v0"


@pytest.mark.parametrize(
    "kwargs",
    [
        {"default_confidence": 1.5},
        {"default_confidence": -0.1},
        {"poll_interval_seconds": 0},
        {"poll_timeout_seconds": 0},
    ],
)
def test_incoherent_config_is_rejected(kwargs: dict[str, float]) -> None:
    with pytest.raises(ValueError):
        TriageConfig(**kwargs)


def test_from_env_reads_hosts_and_key(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("TRIAGE_API_KEY", "envkey")
    monkeypatch.setenv("TRIAGE_PRIVATE_BASE_URL", "https://private.tria.ge/api/v0")
    monkeypatch.setenv("TRIAGE_POLL_INTERVAL", "2")
    cfg = TriageConfig.from_env()
    assert cfg.api_key == "envkey"  # pragma: allowlist secret
    assert cfg.private_configured is True
    assert cfg.poll_interval_seconds == 2.0


def test_from_env_defaults_when_unset(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in (
        "TRIAGE_API_KEY",
        "TRIAGE_PRIVATE_BASE_URL",
        "TRIAGE_BASE_URL",
        "TRIAGE_CACHE_DIR",
    ):
        monkeypatch.delenv(name, raising=False)
    cfg = TriageConfig.from_env()
    assert cfg.api_key is None
    assert cfg.private_base_url is None
    assert cfg.base_url.startswith("https://tria.ge")
