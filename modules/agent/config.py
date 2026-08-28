"""Configuration for the AI shadow agent (agent.shadow).

The agent's provider is SWAPPABLE and OPSEC-gated (R9): Groq (cloud) by default, with a local
Ollama backend for sensitive cases where nothing may leave the machine. ``AGENT_LOCAL_ONLY`` is
the hard OPSEC switch — when set, the agent REFUSES the cloud provider entirely (it never even
constructs a Groq client, so nothing can egress). Keys/endpoints come only from the environment
(R7); their names live in ``.env.example`` with empty values.
"""

from __future__ import annotations

import os
from dataclasses import dataclass

PROVIDER_GROQ = "groq"
PROVIDER_OLLAMA = "ollama"
_LOCAL_PROVIDERS = frozenset({PROVIDER_OLLAMA})
_CLOUD_PROVIDERS = frozenset({PROVIDER_GROQ})
_VALID_PROVIDERS = _LOCAL_PROVIDERS | _CLOUD_PROVIDERS

# Groq is OpenAI-compatible; Ollama exposes an OpenAI-compatible endpoint at /v1 too, so ONE
# chat/completions client shape serves both — they differ only in base URL and auth.
DEFAULT_GROQ_URL = "https://api.groq.com/openai/v1"
# Groq churns models frequently — the previous default (llama-3.3-70b-versatile) was decommissioned
# 2026-06-17 and now 404s. openai/gpt-oss-120b is Groq's active recommended successor (131K context,
# json_mode / structured outputs / reasoning). This is env-overridable via GROQ_MODEL so the NEXT
# deprecation is a config change, not a code change.
DEFAULT_GROQ_MODEL = "openai/gpt-oss-120b"
DEFAULT_OLLAMA_URL = "http://localhost:11434/v1"
DEFAULT_OLLAMA_MODEL = "llama3.1"

_TRUTHY = frozenset({"1", "true", "yes", "on"})


@dataclass(frozen=True)
class AgentConfig:
    """Runtime configuration for the shadow agent.

    * ``provider`` — ``"groq"`` (cloud) or ``"ollama"`` (local).
    * ``local_only`` — the OPSEC hard-switch: when true, the cloud provider is refused.
    * ``groq_*`` / ``ollama_*`` — endpoint, model, and (Groq only) API key, all env-sourced.
    * ``temperature`` / ``max_tokens`` / ``max_suggestions`` — generation + parse bounds.
    * ``json_mode`` — request structured JSON output at the API level
      (``response_format={"type":"json_object"}``) so the model is CONSTRAINED to return a
      parseable JSON object rather than prose. Gated (default on) and falls back cleanly for a
      provider/model that does not support it (the parser then handles the plain response).
    """

    provider: str = PROVIDER_GROQ
    local_only: bool = False
    groq_url: str = DEFAULT_GROQ_URL
    groq_model: str = DEFAULT_GROQ_MODEL
    groq_api_key: str | None = None
    ollama_url: str = DEFAULT_OLLAMA_URL
    ollama_model: str = DEFAULT_OLLAMA_MODEL
    timeout_seconds: float = 60.0
    max_retries: int = 2
    temperature: float = 0.2
    max_tokens: int = 1024
    max_suggestions: int = 8
    max_summary_entities: int = 200
    json_mode: bool = True

    def __post_init__(self) -> None:
        if self.provider not in _VALID_PROVIDERS:
            raise ValueError(
                f"provider must be one of {sorted(_VALID_PROVIDERS)}; got {self.provider!r}"
            )
        # The OPSEC gate, enforced at construction: local-only can NEVER pair with a cloud provider.
        if self.local_only and self.provider in _CLOUD_PROVIDERS:
            raise ValueError(
                f"AGENT_LOCAL_ONLY is set but provider is {self.provider!r} (cloud) — refusing: a "
                "local-only case must use the on-machine provider so nothing egresses (R9)."
            )
        if not 0.0 <= self.temperature <= 2.0:
            raise ValueError(f"temperature must be within [0, 2]; got {self.temperature}")
        if self.max_suggestions < 1:
            raise ValueError("max_suggestions must be >= 1")

    @property
    def is_cloud(self) -> bool:
        return self.provider in _CLOUD_PROVIDERS

    @classmethod
    def from_env(cls) -> AgentConfig:
        """Build config from the environment (R7). ``AGENT_LOCAL_ONLY`` forces a local provider."""
        local_only = (os.environ.get("AGENT_LOCAL_ONLY", "").strip().lower()) in _TRUTHY
        provider = (os.environ.get("AGENT_PROVIDER") or PROVIDER_GROQ).strip().lower()
        # If the operator demanded local-only, the provider is forced local regardless of the
        # AGENT_PROVIDER value — the safe direction is never to reach for the cloud.
        if local_only:
            provider = PROVIDER_OLLAMA
        return cls(
            provider=provider,
            local_only=local_only,
            groq_url=os.environ.get("GROQ_URL") or DEFAULT_GROQ_URL,
            groq_model=os.environ.get("GROQ_MODEL") or DEFAULT_GROQ_MODEL,
            groq_api_key=os.environ.get("GROQ_API_KEY") or None,
            ollama_url=os.environ.get("OLLAMA_URL") or DEFAULT_OLLAMA_URL,
            ollama_model=os.environ.get("OLLAMA_MODEL") or DEFAULT_OLLAMA_MODEL,
            timeout_seconds=float(os.environ.get("AGENT_TIMEOUT", "60")),
            max_retries=int(os.environ.get("AGENT_MAX_RETRIES", "2")),
            temperature=float(os.environ.get("AGENT_TEMPERATURE", "0.2")),
            max_tokens=int(os.environ.get("AGENT_MAX_TOKENS", "1024")),
            max_suggestions=int(os.environ.get("AGENT_MAX_SUGGESTIONS", "8")),
            json_mode=(os.environ.get("AGENT_JSON_MODE", "true").strip().lower()) in _TRUTHY,
        )
