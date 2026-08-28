"""AI shadow agent (Layer 5): ``agent.shadow`` — read-only, advisory, removable.

A "shadow analyst" that reads a case (graph + timeline + correlations) through fixed summary
functions and SUGGESTS investigative leads a human might have missed. It NEVER decides, NEVER
asserts fact, and NEVER writes to the case. Four hard boundaries:

* R5 — constrained read view: fixed pre-written summaries, no raw DB access, no query composition;
  at the DB-privilege level it is a SELECT-only role.
* R6 — no write path to the case: it writes ONLY to ``ai_suggestions`` (pending, probabilistic,
  machine-inferred); a human promotes a suggestion via a separate path.
* R9 — data egress: before anything reaches a cloud model it is de-identified to structural/temporal
  summaries; ``AGENT_LOCAL_ONLY`` forces an on-machine backend so nothing leaves at all.
* Boundary 4 — suggestions are not findings: lower trust than a 4.3 correlation, labelled
  AI-generated, model/provider-tagged, unverified, awaiting review.

Deleting this module leaves the platform fully functional (§3).
"""

from __future__ import annotations

from .agent import ShadowAgentModule
from .config import PROVIDER_GROQ, PROVIDER_OLLAMA, AgentConfig
from .errors import AgentError, LLMError, ModelDeprecatedError
from .models import (
    AgentRun,
    AgentSuggestion,
    RawCaseView,
    RawCorrelation,
    RawEdge,
    RawEntity,
    RawTimeline,
    SanitizedSummary,
    StoredSuggestion,
)
from .provider import LLMProvider, OpenAiCompatibleProvider, build_provider
from .reader import CaseReader
from .sanitize import build_sanitized_summary, render_outbound_payload
from .store import AiSuggestionStore

__all__ = [
    "PROVIDER_GROQ",
    "PROVIDER_OLLAMA",
    "AgentConfig",
    "AgentError",
    "AgentRun",
    "AgentSuggestion",
    "AiSuggestionStore",
    "CaseReader",
    "LLMError",
    "LLMProvider",
    "ModelDeprecatedError",
    "OpenAiCompatibleProvider",
    "RawCaseView",
    "RawCorrelation",
    "RawEdge",
    "RawEntity",
    "RawTimeline",
    "SanitizedSummary",
    "ShadowAgentModule",
    "StoredSuggestion",
    "build_provider",
    "build_sanitized_summary",
    "render_outbound_payload",
]
