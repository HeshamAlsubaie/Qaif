"""The suggestion store — the agent's ONLY write path; it targets ``ai_suggestions`` ALONE (R6).

This module deliberately imports exactly ONE persistent model — :class:`core.db.models.AiSuggestion`
— and no other. It has no reference to ``Evidence``, ``Entity``, ``Relationship``, ``Finding``,
custody, or the graph/timeline backends, so there is structurally no code path by which the agent
can write to the case. Every row it writes is ``status='pending'`` (awaits human review),
``output_type='probabilistic'`` and ``machine_inferred=true`` — the database CHECK constraints make
a confirmed or human-attributed AI row unstorable, so even a bug cannot promote a suggestion.
"""

from __future__ import annotations

from collections.abc import Iterable
from datetime import UTC, datetime

from sqlalchemy.orm import Session

# The ONLY model this module may touch (R6). Importing anything else here would be the bug.
from core.db.models import AiSuggestion

from .models import AgentSuggestion, StoredSuggestion


class AiSuggestionStore:
    """Persists AI suggestions to ``ai_suggestions`` only — pending, probabilistic, machine-AI."""

    def __init__(self, session: Session) -> None:
        self._session = session

    def persist(
        self,
        *,
        case_id: int,
        prompt_hash: str,
        suggestions: Iterable[AgentSuggestion],
        cited_evidence_ids: tuple[int, ...],
        now: datetime | None = None,
    ) -> tuple[StoredSuggestion, ...]:
        """Insert each suggestion into ``ai_suggestions`` (pending, awaiting human review).

        Requires at least one cited evidence id — a citation-free AI output is unstorable (R6); the
        caller logs and stores nothing when a case has no evidence to ground the suggestion in.
        Returns the stored rows; it NEVER writes to any other table.
        """
        if not cited_evidence_ids:
            return ()
        created_at = now or datetime.now(UTC)
        stored: list[StoredSuggestion] = []
        for suggestion in suggestions:
            row = AiSuggestion(
                case_id=case_id,
                prompt_hash=prompt_hash,
                output_text=suggestion.lead,
                cited_evidence_ids=list(cited_evidence_ids),
                provider=suggestion.provider,
                model_name=suggestion.model_name,
                model_version=f"{suggestion.provider}:{suggestion.model_name}",
                output_type="probabilistic",  # R4: never confirmed (DB CHECK also enforces it)
                machine_inferred=True,  # R6: always AI (DB CHECK also enforces it)
                reasoning=suggestion.reasoning,
                created_at=created_at,
                status="pending",  # R6: awaits human review; the agent never sets accepted/rejected
            )
            self._session.add(row)
            self._session.flush()
            stored.append(
                StoredSuggestion(
                    suggestion_id=row.id,
                    suggestion=suggestion,
                    cited_evidence_ids=cited_evidence_ids,
                )
            )
        return tuple(stored)
