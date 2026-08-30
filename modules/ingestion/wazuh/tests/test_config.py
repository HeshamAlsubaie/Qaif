"""Unit tests for WazuhConfig: env loading (R7), the dormant pivot, TLS flag, index exclusion."""

from __future__ import annotations

import pytest

from modules.ingestion.wazuh import WazuhConfig

_WAZUH_VARS = (
    "WAZUH_URL",
    "WAZUH_USER",
    "WAZUH_PASSWORD",
    "WAZUH_VERIFY_TLS",
    "WAZUH_INDEX_PATTERN",
    "WAZUH_EXCLUDE_INDICES",
    "WAZUH_TIMEOUT",
    "WAZUH_DEFAULT_SIZE",
    "WAZUH_MAX_SIZE",
)


@pytest.fixture(autouse=True)
def _clear_env(monkeypatch: pytest.MonkeyPatch) -> None:
    """A clean slate so from_env reflects only what each test sets."""
    for var in _WAZUH_VARS:
        monkeypatch.delenv(var, raising=False)


def test_dormant_when_unconfigured() -> None:
    """No URL/user/password → the source is dormant (not configured)."""
    assert WazuhConfig().configured is False
    assert WazuhConfig(url="https://x:9200").configured is False  # user/password still missing
    assert WazuhConfig(url="https://x:9200", user="u").configured is False


def test_configured_only_with_url_user_password() -> None:
    cfg = WazuhConfig(
        url="https://172.20.10.3:9200",
        user="admin",
        password="secret",  # pragma: allowlist secret
    )  # pragma: allowlist secret
    assert cfg.configured is True


def test_from_env_reads_all_vars(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("WAZUH_URL", "https://172.20.10.3:9200")
    monkeypatch.setenv("WAZUH_USER", "admin")
    monkeypatch.setenv("WAZUH_PASSWORD", "secret")  # pragma: allowlist secret
    monkeypatch.setenv("WAZUH_VERIFY_TLS", "true")
    monkeypatch.setenv("WAZUH_INDEX_PATTERN", "custom-alerts-*")
    monkeypatch.setenv("WAZUH_EXCLUDE_INDICES", "custom-alerts-*2024*, custom-alerts-*2025*")
    monkeypatch.setenv("WAZUH_MAX_SIZE", "500")
    cfg = WazuhConfig.from_env()
    assert cfg.url == "https://172.20.10.3:9200"
    assert cfg.user == "admin"
    assert cfg.password == "secret"  # pragma: allowlist secret  # noqa: S105
    assert cfg.configured is True
    assert cfg.verify_tls is True
    assert cfg.index_pattern == "custom-alerts-*"
    assert cfg.exclude_indices == ("custom-alerts-*2024*", "custom-alerts-*2025*")
    assert cfg.max_size == 500


def test_verify_tls_defaults_false_for_self_signed_cert() -> None:
    """The Indexer's self-signed cert means verify_tls is off by default (unlike MISP)."""
    assert WazuhConfig.from_env().verify_tls is False


def test_default_index_pattern_and_stale_exclusion() -> None:
    cfg = WazuhConfig.from_env()
    assert cfg.index_pattern == "wazuh-alerts-*"
    assert cfg.exclude_indices == ("wazuh-alerts-*2025*",)
    # The negative-index expression excludes the stale 2025.* indices from the live feed.
    assert cfg.index_expression == "wazuh-alerts-*,-wazuh-alerts-*2025*"


def test_index_expression_excludes_every_configured_pattern() -> None:
    cfg = WazuhConfig(index_pattern="wazuh-alerts-*", exclude_indices=("a2025*", "b2024*"))
    assert cfg.index_expression == "wazuh-alerts-*,-a2025*,-b2024*"
