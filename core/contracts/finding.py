"""The Finding model — a human-readable statement backed by evidence (R4)."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Self

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from .common import OutputType, fill_zone_provenance, require_utc, validate_confidence


class Finding(BaseModel):
    """A human-readable finding that always cites its evidence and module.

    A probabilistic finding must additionally carry non-empty
    ``method_description`` and ``limitations`` so an investigator can read *why*
    the tool believes something and *how it could be wrong* (R4), and a
    ``confidence`` — it is destined for the ``probabilistic_findings`` table, whose
    confidence column is NOT NULL. A confirmed finding must carry NO confidence
    (R4: confidence is the mark of probabilistic output). These invariants are
    symmetric with :class:`core.contracts.Entity`.
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    summary: str = Field(min_length=1)
    timestamp: datetime
    timestamp_original_tz: str = Field(min_length=1)
    evidence_id: str = Field(min_length=1)
    module_id: str = Field(min_length=1)
    output_type: OutputType
    confidence: float | None = None
    method_description: str = ""
    limitations: str = ""

    @model_validator(mode="before")
    @classmethod
    def _record_original_timezone(cls, data: Any) -> Any:  # noqa: ANN401 (pydantic before-validator input is arbitrary)
        """Capture the timestamp's original zone before UTC conversion (R8)."""
        if not isinstance(data, dict):
            return data
        return fill_zone_provenance(data, {"timestamp": "timestamp_original_tz"})

    @field_validator("timestamp", mode="after")
    @classmethod
    def _timestamp_must_be_utc(cls, value: datetime) -> datetime:
        return require_utc(value)

    @field_validator("confidence")
    @classmethod
    def _confidence_in_range(cls, value: float | None) -> float | None:
        return validate_confidence(value)

    @model_validator(mode="after")
    def _probabilistic_needs_reasoning(self) -> Self:
        if self.output_type == "probabilistic":
            if not self.method_description.strip():
                raise ValueError(
                    "a probabilistic finding requires a non-empty method_description (R4)"
                )
            if not self.limitations.strip():
                raise ValueError("a probabilistic finding requires non-empty limitations (R4)")
            if self.confidence is None:
                raise ValueError("a probabilistic finding requires a confidence (R4)")
        elif self.confidence is not None:
            raise ValueError("a confirmed finding must not carry a confidence (R4)")
        return self
