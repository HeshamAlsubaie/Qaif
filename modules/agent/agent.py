"""The shadow agent orchestrator (agent.shadow): read -> sanitize -> prompt -> parse -> suggest.

It ties the four boundaries together: read the case through the fixed summary functions (R5),
de-identify it before anything leaves the machine (R9), prompt the model, parse discrete
suggestions, and persist them to ``ai_suggestions`` ONLY (R6) as unverified, human-review-gated
leads (Boundary 4). A model failure or an unparseable/empty response is a logged non-event — no
crash, no fabricated suggestion. Deleting this module leaves the platform fully functional (§3).
"""

from __future__ import annotations

import hashlib
import json
import logging
from datetime import UTC, datetime
from typing import Any

from .config import AgentConfig
from .errors import LLMError, ModelDeprecatedError
from .models import AgentRun, AgentSuggestion
from .provider import LLMProvider
from .reader import CaseReader
from .sanitize import build_sanitized_summary, render_outbound_payload
from .store import AiSuggestionStore

_MODULE_ID = "agent.shadow"
_MODULE_VERSION = "1.0.0"

logger = logging.getLogger(_MODULE_ID)

# Static instruction — carries NO case data, so nothing sensitive is in it.
_SYSTEM_PROMPT = (
    "You are a forensic DFIR shadow analyst. You are given a DE-IDENTIFIED structural and temporal "
    "summary of ONE case: entities are opaque tokens (E1, E2, ...) with only their type, role, "
    "identity class, evidential tier, degree, and correlation signals — you have NO raw values, "
    "names, addresses, credentials, or evidence content, and you must not ask for them. Your job "
    "is to suggest investigative leads, gaps, or correlations a human analyst should CHECK — a "
    "second set of eyes. You do not decide and you never assert anything as fact; every item is a "
    "suggestion for human review. Reference entities by their tokens. Respond with ONLY a JSON "
    'object of the form {"suggestions": [{"lead": "...", "reasoning": "..."}]} and nothing else.'
)
_TASK = (
    "\n\nTASK: From the summary above, propose specific investigative leads, coverage gaps, or "
    "likely-but-unconfirmed correlations a human should verify. Ground each in the structure "
    "and timing shown. Return the JSON object only."
)


class ShadowAgentModule:
    """The AI shadow analyst: suggests leads for human review — reads the case, never writes it."""

    module_id: str = _MODULE_ID
    module_version: str = _MODULE_VERSION

    def __init__(
        self,
        reader: CaseReader,
        provider: LLMProvider,
        store: AiSuggestionStore,
        config: AgentConfig,
    ) -> None:
        self._reader = reader
        self._provider = provider
        self._store = store
        self._config = config

    def suggest_for_case(self, case_id: int) -> AgentRun:
        """Produce AI suggestions for *case_id* and persist them to ``ai_suggestions`` only.

        Returns an :class:`AgentRun` with the exact sanitized ``outbound_payload`` (so a test can
        prove no sensitive field egressed) and the stored suggestions. On a model failure / empty or
        unparseable response, ``stored`` is empty and ``error`` is set — a logged non-event.
        """
        raw = self._reader.read_case(case_id)
        summary, _token_map = build_sanitized_summary(raw, self._config)
        user = render_outbound_payload(summary) + _TASK
        outbound_payload = _SYSTEM_PROMPT + "\n" + user

        # R9: log the external egress (metadata only — the payload is already de-identified).
        logger.info(
            "agent egress: provider=%s model=%s case=%s payload_bytes=%d",
            self._provider.provider_name,
            self._provider.model_name,
            case_id,
            len(outbound_payload.encode("utf-8")),
        )

        run = AgentRun(
            case_id=case_id,
            provider=self._provider.provider_name,
            model_name=self._provider.model_name,
            outbound_payload=outbound_payload,
        )
        try:
            completion = self._provider.generate(_SYSTEM_PROMPT, user)
        except ModelDeprecatedError as exc:
            # A config problem that fails EVERY run until fixed — surface it LOUD (error level),
            # naming the dead model + the GROQ_MODEL fix. Never a silent skip, never a crash.
            logger.error("agent model DEPRECATED (case=%s): %s", case_id, exc)
            return _with_error(run, str(exc))
        except LLMError as exc:
            logger.warning(
                "agent model failure (case=%s): %s — no suggestion produced", case_id, exc
            )
            return _with_error(run, str(exc))

        suggestions = self._parse(completion)
        if not suggestions:
            logger.info("agent produced no parseable suggestions (case=%s)", case_id)
            return _with_error(run, "model returned no parseable suggestions")
        if not raw.evidence_ids:
            # R6: a citation-free AI output is unstorable; surface it, store nothing.
            logger.warning("case=%s has no evidence to cite; not persisting suggestions", case_id)
            return _with_error(run, "no evidence to cite — suggestions not persisted (R6)")

        prompt_hash = hashlib.sha256(outbound_payload.encode("utf-8")).hexdigest()
        stored = self._store.persist(
            case_id=case_id,
            prompt_hash=prompt_hash,
            suggestions=suggestions,
            cited_evidence_ids=raw.evidence_ids,
            now=datetime.now(UTC),
        )
        return AgentRun(
            case_id=case_id,
            provider=self._provider.provider_name,
            model_name=self._provider.model_name,
            outbound_payload=outbound_payload,
            stored=stored,
        )

    def _parse(self, completion: str) -> tuple[AgentSuggestion, ...]:
        """Parse the model's JSON into suggestions; on any failure return none (no fabrication).

        Accepts BOTH shapes the model may return: a ``{"suggestions": [...]}`` object and a bare
        ``[{"lead", "reasoning"}]`` array (also a single ``{"lead", ...}`` object). Genuinely
        unparseable text yields no suggestions — never a fabricated one.
        """
        entries = _suggestion_entries(completion)
        out: list[AgentSuggestion] = []
        for entry in entries[: self._config.max_suggestions]:
            if not isinstance(entry, dict):
                continue
            lead = entry.get("lead")
            reasoning = entry.get("reasoning")
            if not isinstance(lead, str) or not lead.strip():
                continue
            out.append(
                AgentSuggestion(
                    lead=lead.strip(),
                    reasoning=reasoning.strip() if isinstance(reasoning, str) else "",
                    provider=self._provider.provider_name,
                    model_name=self._provider.model_name,
                )
            )
        return tuple(out)


def _with_error(run: AgentRun, message: str) -> AgentRun:
    return AgentRun(
        case_id=run.case_id,
        provider=run.provider,
        model_name=run.model_name,
        outbound_payload=run.outbound_payload,
        stored=(),
        error=message,
    )


def _suggestion_entries(text: str) -> list[Any]:
    """Extract the list of suggestion entries from a model response, tolerant of both JSON shapes.

    Handles a ``{"suggestions": [...]}`` object, a bare ``[...]`` array, and a single
    ``{"lead": ...}`` object, whether returned raw (json_mode) or wrapped in prose / a ``json``
    code fence. Returns ``[]`` for genuinely unparseable text — the caller then fabricates nothing.
    """
    parsed = _extract_json_value(text)
    if isinstance(parsed, list):
        return parsed
    if isinstance(parsed, dict):
        entries = parsed.get("suggestions")
        if isinstance(entries, list):
            return entries
        # A single suggestion object returned on its own.
        if isinstance(parsed.get("lead"), str):
            return [parsed]
    return []


def _extract_json_value(text: str) -> Any:  # noqa: ANN401 (model JSON shape is API-specific)
    """Best-effort extract of a JSON object OR array from a model response (tolerates fences)."""
    candidate = text.strip()
    if candidate.startswith("```"):
        # Strip a ```json ... ``` fence if present.
        candidate = candidate.strip("`")
        newline = candidate.find("\n")
        if newline != -1:
            candidate = candidate[newline + 1 :]
    # Try the container whose opener appears FIRST (so a bare ``[...]`` array is read as an array,
    # not mis-sliced into its first object), then the other as a fallback.
    brace, bracket = candidate.find("{"), candidate.find("[")
    object_first = bracket == -1 or (brace != -1 and brace <= bracket)
    delimiters = (("{", "}"), ("[", "]")) if object_first else (("[", "]"), ("{", "}"))
    for open_char, close_char in delimiters:
        start, end = candidate.find(open_char), candidate.rfind(close_char)
        if start == -1 or end == -1 or end <= start:
            continue
        try:
            return json.loads(candidate[start : end + 1])
        except json.JSONDecodeError:
            continue
    return None
