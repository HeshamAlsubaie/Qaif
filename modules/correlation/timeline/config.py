"""Configuration for the timeline reconciliation (correlation.timeline).

Everything that decides *when the module must surface ambiguity instead of ordering* lives here,
as reviewable values rather than scattered literals: the clock-skew threshold, how each source's
precision is known, which tz labels mean "not recorded at source", and the confidence a
lead-not-fact ambiguity finding carries. The module reads Postgres and calls no external service,
so there is no endpoint/secret here.
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass, field

from .models import SECOND, VALID_PRECISIONS

# tz labels that mean the original timezone was NOT recorded at source (case-insensitive). A
# blank string counts too. When an event's recorded tz matches one of these, its UTC rests on an
# assumption (ambiguity #1), not a fact.
DEFAULT_ASSUMED_TZ_MARKERS: frozenset[str] = frozenset(
    {"", "unknown", "unknown-tz", "assumed", "?", "n/a", "na", "none", "null", "unspecified"}
)

# The zone a source is taken to have assumed when it did not record one (used to derive UTC and
# to word the finding: "UTC derived from assumed tz (UTC) — not recorded at source").
DEFAULT_ASSUMED_TZ = "UTC"

# Per-source known precision. Absent a source, DEFAULT_PRECISION applies. Coarsening is the SAFE
# direction: it never claims finer certainty than a source warrants (e.g. ransomware.live's
# 'discovered' is a date, so it is day-precision).
DEFAULT_SOURCE_PRECISION: dict[str, str] = {"ingestion.darkweb": "day"}
DEFAULT_PRECISION = SECOND

# Two cross-source events within this many seconds MAY be simultaneous or reversed (real clocks
# disagree). A few seconds is the documented default.
DEFAULT_SKEW_THRESHOLD_SECONDS = 2.0

# Confidence an ambiguity finding carries: it is the trust in the SURFACED order, deliberately low
# because the order is not determinable. It is not a claim of fact (R4).
DEFAULT_AMBIGUITY_CONFIDENCE = 0.5


@dataclass(frozen=True)
class TimelineConfig:
    """Runtime configuration for the timeline reconciler.

    * ``skew_threshold_seconds`` — cross-source gap under which relative order is uncertain.
    * ``default_precision`` / ``source_precision`` — how each source's precision is known.
    * ``assumed_tz_markers`` / ``assumed_tz`` — how "tz not recorded" is detected and worded.
    * ``ambiguity_confidence`` — the confidence every probabilistic ambiguity finding carries.
    """

    skew_threshold_seconds: float = DEFAULT_SKEW_THRESHOLD_SECONDS
    default_precision: str = DEFAULT_PRECISION
    source_precision: dict[str, str] = field(default_factory=lambda: dict(DEFAULT_SOURCE_PRECISION))
    assumed_tz_markers: frozenset[str] = DEFAULT_ASSUMED_TZ_MARKERS
    assumed_tz: str = DEFAULT_ASSUMED_TZ
    ambiguity_confidence: float = DEFAULT_AMBIGUITY_CONFIDENCE

    def __post_init__(self) -> None:
        if self.skew_threshold_seconds < 0:
            raise ValueError(
                f"skew_threshold_seconds must be >= 0; got {self.skew_threshold_seconds}"
            )
        if not 0.0 <= self.ambiguity_confidence <= 1.0:
            raise ValueError(
                f"ambiguity_confidence must be within [0, 1]; got {self.ambiguity_confidence}"
            )
        if self.default_precision not in VALID_PRECISIONS:
            raise ValueError(f"default_precision must be one of {sorted(VALID_PRECISIONS)}")
        bad = {m: p for m, p in self.source_precision.items() if p not in VALID_PRECISIONS}
        if bad:
            raise ValueError(f"source_precision has invalid precision(s): {bad}")

    def precision_for(self, source_module: str) -> str:
        """The configured precision for *source_module*, or the default."""
        return self.source_precision.get(source_module, self.default_precision)

    def is_assumed_marker(self, raw_tz: str | None) -> bool:
        """Whether a recorded tz label means the zone was NOT recorded at source."""
        if raw_tz is None:
            return True
        return raw_tz.strip().lower() in self.assumed_tz_markers

    @classmethod
    def from_env(cls) -> TimelineConfig:
        """Build config from the environment (R7). All knobs have safe defaults."""
        raw_precision = os.environ.get("TIMELINE_SOURCE_PRECISION")
        source_precision = dict(DEFAULT_SOURCE_PRECISION)
        if raw_precision:
            parsed = json.loads(raw_precision)
            if isinstance(parsed, dict):
                source_precision = {str(k): str(v) for k, v in parsed.items()}
        return cls(
            skew_threshold_seconds=float(
                os.environ.get(
                    "TIMELINE_SKEW_THRESHOLD_SECONDS", str(DEFAULT_SKEW_THRESHOLD_SECONDS)
                )
            ),
            default_precision=os.environ.get("TIMELINE_DEFAULT_PRECISION") or DEFAULT_PRECISION,
            source_precision=source_precision,
            assumed_tz=os.environ.get("TIMELINE_ASSUMED_TZ") or DEFAULT_ASSUMED_TZ,
            ambiguity_confidence=float(
                os.environ.get("TIMELINE_AMBIGUITY_CONFIDENCE", str(DEFAULT_AMBIGUITY_CONFIDENCE))
            ),
        )
