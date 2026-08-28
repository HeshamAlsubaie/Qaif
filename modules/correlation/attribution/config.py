"""Configuration for the attribution engine (correlation.attribution).

The one thing that matters here is the CONVERGENCE curve — how the count of INDEPENDENT signals
becomes a confidence — plus the caps that keep a hub fact from manufacturing spurious signals.
Everything is a reviewable value, not a scattered literal. The module reads 4.1/4.2 and calls no
external service, so there is no endpoint/secret.

A correlation is NEVER certain: ``max_confidence`` is deliberately below 1.0, and a single
independent signal earns only ``single_signal_confidence`` (a flagged weak lead), never a strong
assertion.
"""

from __future__ import annotations

import os
from dataclasses import dataclass

# A lone independent signal is a weak lead — low confidence, explicitly flagged single-signal.
DEFAULT_SINGLE_SIGNAL_CONFIDENCE = 0.3
# Each ADDITIONAL independent signal (resting on a different fact) raises confidence by this much.
DEFAULT_CONVERGENCE_STEP = 0.25
# The ceiling: a correlation is a probable link, never a fact, so confidence never reaches 1.0.
DEFAULT_MAX_CONFIDENCE = 0.85
# A single evidence/strong-entity linking more than this many nodes is a HUB, not a meaningful
# co-occurrence — its pairwise co-occurrence signals are suppressed (and the suppression is
# recorded), so a shared "everything references this evidence" fact cannot fabricate correlations.
DEFAULT_MAX_COOCCURRENCE_GROUP = 25


@dataclass(frozen=True)
class AttributionConfig:
    """Runtime configuration for the convergence scoring.

    * ``single_signal_confidence`` — the low, flagged confidence of a lone independent signal.
    * ``convergence_step`` — the rise per additional INDEPENDENT signal.
    * ``max_confidence`` — the ceiling (< 1.0: a correlation is never certain).
    * ``max_cooccurrence_group`` — hub-suppression cap for shared-fact groups.
    """

    single_signal_confidence: float = DEFAULT_SINGLE_SIGNAL_CONFIDENCE
    convergence_step: float = DEFAULT_CONVERGENCE_STEP
    max_confidence: float = DEFAULT_MAX_CONFIDENCE
    max_cooccurrence_group: int = DEFAULT_MAX_COOCCURRENCE_GROUP

    def __post_init__(self) -> None:
        for name in ("single_signal_confidence", "convergence_step", "max_confidence"):
            value = getattr(self, name)
            if not 0.0 <= value <= 1.0:
                raise ValueError(f"{name} must be within [0, 1]; got {value}")
        if self.max_confidence >= 1.0:
            raise ValueError(
                "max_confidence must be < 1.0: a correlation is never a confirmed fact"
            )
        if self.single_signal_confidence > self.max_confidence:
            raise ValueError("single_signal_confidence must be <= max_confidence")
        if self.max_cooccurrence_group < 2:
            raise ValueError("max_cooccurrence_group must be >= 2")

    def confidence_for(self, independent_signals: int) -> float:
        """The convergence confidence for *independent_signals* distinct signals (>= 1)."""
        if independent_signals <= 0:
            return 0.0
        raw = self.single_signal_confidence + (independent_signals - 1) * self.convergence_step
        return min(self.max_confidence, raw)

    @classmethod
    def from_env(cls) -> AttributionConfig:
        """Build config from the environment (R7). All knobs have safe defaults."""
        return cls(
            single_signal_confidence=float(
                os.environ.get(
                    "ATTRIBUTION_SINGLE_SIGNAL_CONFIDENCE", str(DEFAULT_SINGLE_SIGNAL_CONFIDENCE)
                )
            ),
            convergence_step=float(
                os.environ.get("ATTRIBUTION_CONVERGENCE_STEP", str(DEFAULT_CONVERGENCE_STEP))
            ),
            max_confidence=float(
                os.environ.get("ATTRIBUTION_MAX_CONFIDENCE", str(DEFAULT_MAX_CONFIDENCE))
            ),
            max_cooccurrence_group=int(
                os.environ.get(
                    "ATTRIBUTION_MAX_COOCCURRENCE_GROUP", str(DEFAULT_MAX_COOCCURRENCE_GROUP)
                )
            ),
        )
