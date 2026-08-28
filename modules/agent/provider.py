"""The swappable model backend: Groq (cloud) or Ollama (local), OpenAI-compatible (R9).

Both backends speak the OpenAI ``/chat/completions`` shape, so ONE client serves both — they differ
only in base URL and auth. :func:`build_provider` honours the OPSEC gate: when ``AGENT_LOCAL_ONLY``
is set the config is already forced to the local provider (and rejects a cloud provider at
construction), so this function can never hand back a Groq client for a local-only case — nothing
egresses. A model failure raises :class:`LLMError`, which the agent turns into a logged non-event
(never a crash, never a fabricated suggestion).
"""

from __future__ import annotations

from typing import Any, Protocol, runtime_checkable

from modules.analysis.crypto.cache import RateLimiter
from modules.analysis.crypto.errors import DataSourceError
from modules.analysis.crypto.http import JsonHttpClient
from modules.analysis.crypto.ipv4 import pin_ipv4

from .config import PROVIDER_GROQ, PROVIDER_OLLAMA, AgentConfig
from .errors import LLMError, ModelDeprecatedError

# Substrings in a failed request that mean the configured model is no longer served. Groq returns
# HTTP 404 with a ``model_decommissioned`` / ``model_not_found`` body when a model is retired.
_MODEL_DEPRECATION_MARKERS = (
    "http 404",
    "model_decommissioned",
    "model_not_found",
    "does not exist",
)

# Substrings that suggest the provider rejected the structured-output param (an older/other backend
# that does not support ``response_format``). On these we fall back cleanly to a plain call and let
# the hardened parser extract the JSON. A 400 is the usual signal (the error body naming the param
# is not surfaced by the read-only client, so the status is the reliable marker).
_UNSUPPORTED_FORMAT_MARKERS = ("http 400", "response_format", "json_object")

# The structured-output request that CONSTRAINS an OpenAI-compatible model to return a JSON object.
JSON_OBJECT_RESPONSE_FORMAT: dict[str, str] = {"type": "json_object"}


@runtime_checkable
class LLMProvider(Protocol):
    """A model backend: given a system + user prompt, return the raw completion text."""

    provider_name: str
    model_name: str

    def generate(self, system: str, user: str) -> str: ...


class OpenAiCompatibleProvider:
    """A ``/chat/completions`` client for any OpenAI-compatible endpoint (Groq or Ollama)."""

    def __init__(
        self,
        *,
        provider_name: str,
        base_url: str,
        model_name: str,
        api_key: str | None,
        http: JsonHttpClient,
        pin_host: str | None = None,
        temperature: float = 0.2,
        max_tokens: int = 1024,
        response_format: dict[str, str] | None = None,
    ) -> None:
        self.provider_name = provider_name
        self.model_name = model_name
        self._base = base_url.rstrip("/")
        self._api_key = api_key
        self._http = http
        self._pin_host = pin_host
        self._temperature = temperature
        self._max_tokens = max_tokens
        # When set, the API is asked to CONSTRAIN output to structured JSON (json_mode).
        self._response_format = response_format

    def generate(self, system: str, user: str) -> str:
        """POST the chat request and return the assistant text, or raise :class:`LLMError`.

        Only the sanitized *user* summary + the static *system* instruction are sent (R9). When
        ``response_format`` is set, the model is forced to return a JSON object (json_mode); if the
        provider rejects that param, the call falls back cleanly to a plain request and the parser
        extracts the JSON. A transport/throttle failure or an unexpected response shape becomes an
        :class:`LLMError`; it is never swallowed and never turned into a fabricated answer.
        """
        base: dict[str, Any] = {
            "model": self.model_name,
            "temperature": self._temperature,
            "max_tokens": self._max_tokens,
            "messages": [
                {"role": "system", "content": system},
                {"role": "user", "content": user},
            ],
        }
        if self._response_format is None:
            return self._extract_content(self._post_checked(base))
        try:
            payload = self._post({**base, "response_format": self._response_format})
        except DataSourceError as exc:
            self._raise_if_model_deprecated(exc)
            if not _looks_like_unsupported_format(exc):
                raise LLMError(f"{self.provider_name} request failed: {exc}") from exc
            # Fall back cleanly: this provider/model does not support the structured-output param.
            payload = self._post_checked(base)
        return self._extract_content(payload)

    def _headers(self) -> dict[str, str] | None:
        return {"Authorization": f"Bearer {self._api_key}"} if self._api_key else None

    def _post(self, body: dict[str, Any]) -> Any:  # noqa: ANN401 (model JSON shape is API-specific)
        """Raw POST — raises :class:`DataSourceError` on transport/HTTP failure."""
        with pin_ipv4(self._pin_host):
            return self._http.post_json(
                f"{self._base}/chat/completions", body, extra_headers=self._headers()
            )

    def _post_checked(self, body: dict[str, Any]) -> Any:  # noqa: ANN401 (model JSON shape)
        """POST mapping a failure to a deprecation or generic :class:`LLMError` (no fabrication)."""
        try:
            return self._post(body)
        except DataSourceError as exc:
            self._raise_if_model_deprecated(exc)
            raise LLMError(f"{self.provider_name} request failed: {exc}") from exc

    def _raise_if_model_deprecated(self, exc: DataSourceError) -> None:
        """Turn a "model no longer served" failure into a CLEAR, LOUD operator-facing error.

        Groq retires models frequently (a 404 / ``model_decommissioned`` / ``model_not_found``). A
        silent skip would mean the agent quietly produces nothing on EVERY run, so this raises a
        distinct :class:`ModelDeprecatedError` that names the dead model and tells the operator to
        update ``GROQ_MODEL`` — never a bare crash, never a fabricated answer.
        """
        detail = str(exc).lower()
        if not any(marker in detail for marker in _MODEL_DEPRECATION_MARKERS):
            return
        raise ModelDeprecatedError(
            f"{self.provider_name} model {self.model_name!r} is NO LONGER SERVED "
            f"(deprecated / decommissioned / not found). {self.provider_name} churns models "
            f"frequently; set the GROQ_MODEL environment variable to a currently-active model "
            f"(see https://console.groq.com/docs/models) and re-run. Underlying error: {exc}"
        ) from exc

    def _extract_content(self, payload: Any) -> str:  # noqa: ANN401 (model JSON shape is API-specific)
        if not isinstance(payload, dict):
            raise LLMError(f"{self.provider_name} returned a non-object response")
        choices = payload.get("choices")
        if not isinstance(choices, list) or not choices:
            raise LLMError(f"{self.provider_name} response carried no choices")
        message = choices[0].get("message") if isinstance(choices[0], dict) else None
        content = message.get("content") if isinstance(message, dict) else None
        if not isinstance(content, str):
            raise LLMError(f"{self.provider_name} response carried no message content")
        return content


def _looks_like_unsupported_format(exc: DataSourceError) -> bool:
    """Whether a failure suggests the provider rejected the structured-output param (fallback)."""
    detail = str(exc).lower()
    return any(marker in detail for marker in _UNSUPPORTED_FORMAT_MARKERS)


def build_provider(config: AgentConfig, http: JsonHttpClient | None = None) -> LLMProvider:
    """Build the configured backend, enforcing the OPSEC gate (never cloud when local-only)."""
    if config.local_only and config.is_cloud:  # defence-in-depth (config already rejects this)
        raise LLMError("local-only case refuses a cloud provider — nothing may egress (R9)")
    client = http or JsonHttpClient(
        config.timeout_seconds, RateLimiter(0.0), max_retries=config.max_retries
    )
    # Structured JSON output when json_mode is on; the prompt already contains the word "json"
    # (json_object mode requires it) and the fallback keeps a non-supporting provider working.
    response_format = JSON_OBJECT_RESPONSE_FORMAT if config.json_mode else None
    if config.provider == PROVIDER_GROQ:
        if not config.groq_api_key:
            raise LLMError("Groq provider requires GROQ_API_KEY (none provided)")
        return OpenAiCompatibleProvider(
            provider_name=PROVIDER_GROQ,
            base_url=config.groq_url,
            model_name=config.groq_model,
            api_key=config.groq_api_key,
            http=client,
            pin_host="api.groq.com",
            temperature=config.temperature,
            max_tokens=config.max_tokens,
            response_format=response_format,  # gpt-oss-120b supports json_mode
        )
    return OpenAiCompatibleProvider(
        provider_name=PROVIDER_OLLAMA,
        base_url=config.ollama_url,
        model_name=config.ollama_model,
        api_key=None,  # local, no key, no egress
        http=client,
        pin_host=None,
        temperature=config.temperature,
        max_tokens=config.max_tokens,
        # Ollama's /v1 accepts response_format on recent versions; older ones fall back cleanly.
        response_format=response_format,
    )
