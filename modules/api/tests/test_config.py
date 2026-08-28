"""ApiConfig is env-sourced (R7): URLs, CORS origins, and the approver-identity fallback."""

from __future__ import annotations

import pytest

from modules.api.config import DEFAULT_CORS_ORIGINS, ApiConfig

_KEYS = (
    "APP_DATABASE_URL",
    "API_READ_DATABASE_URL",
    "API_CORS_ORIGINS",
    "API_APPROVER_IDENTITY",
)


@pytest.fixture
def clean_env(monkeypatch):
    for key in _KEYS:
        monkeypatch.delenv(key, raising=False)
    return monkeypatch


def test_defaults_when_nothing_set(clean_env) -> None:
    config = ApiConfig.from_env()
    assert config.read_database_url is None
    assert config.write_database_url is None
    assert config.cors_origins == DEFAULT_CORS_ORIGINS
    assert config.approver_identity is None


def test_read_url_defaults_to_app_url(clean_env) -> None:
    clean_env.setenv("APP_DATABASE_URL", "postgresql+psycopg://app@h/db")
    config = ApiConfig.from_env()
    assert config.write_database_url == "postgresql+psycopg://app@h/db"
    assert config.read_database_url == "postgresql+psycopg://app@h/db"


def test_dedicated_read_url_overrides(clean_env) -> None:
    clean_env.setenv("APP_DATABASE_URL", "postgresql+psycopg://app@h/db")
    clean_env.setenv("API_READ_DATABASE_URL", "postgresql+psycopg://ro@h/db")
    config = ApiConfig.from_env()
    assert config.read_database_url == "postgresql+psycopg://ro@h/db"
    assert config.write_database_url == "postgresql+psycopg://app@h/db"


def test_cors_origins_parsed_and_trimmed(clean_env) -> None:
    clean_env.setenv("API_CORS_ORIGINS", " http://localhost:5173 , http://127.0.0.1:5173 ,")
    config = ApiConfig.from_env()
    assert config.cors_origins == ("http://localhost:5173", "http://127.0.0.1:5173")


def test_approver_identity_read_from_env(clean_env) -> None:
    clean_env.setenv("API_APPROVER_IDENTITY", "duty.analyst")
    assert ApiConfig.from_env().approver_identity == "duty.analyst"
