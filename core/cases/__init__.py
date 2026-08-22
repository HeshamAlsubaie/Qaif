"""Case-management domain surface (schema only for now).

Exposes the :class:`~core.cases.models.Case` root and its lifecycle enum.
"""

from __future__ import annotations

from core.cases.models import Case, CaseStatus

__all__ = ["Case", "CaseStatus"]
