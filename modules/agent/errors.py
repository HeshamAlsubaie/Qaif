"""Exceptions for the AI shadow agent (agent.shadow).

A model failure is a LOUD, catchable event — never silently swallowed and never turned into a
fabricated suggestion. :class:`LLMError` is caught by the agent and logged as a non-event.
"""

from __future__ import annotations

__all__ = ["AgentError", "LLMError", "ModelDeprecatedError"]


class AgentError(Exception):
    """Base class for shadow-agent failures."""


class LLMError(AgentError):
    """The model backend could not be reached, was refused, or returned an unusable response."""


class ModelDeprecatedError(LLMError):
    """The configured model is no longer served (404 / decommissioned / not found).

    A DISTINCT, LOUD, operator-facing failure — not a transient hiccup. Groq churns models
    frequently, so this WILL recur; the message names the dead model and instructs the operator to
    set ``GROQ_MODEL`` to a currently-active model. It is a config problem (every run fails until
    fixed), never a silent skip and never a fabricated suggestion.
    """
