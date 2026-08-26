"""Configuration for the mixer/clustering module: toggles, confidences, thresholds.

Everything this module emits is an *inference* (R4), so every knob here shapes a
probabilistic score or a structural threshold — never a switch that turns an
inference into a confirmed fact. Two design commitments live in this config:

* **Each heuristic is individually toggleable** (``enable_common_input``,
  ``enable_change_detection``, ``enable_mixer_detection``). An investigator who
  distrusts a heuristic for a given case can disable it without touching code, and
  the disabled heuristic then produces nothing at all.
* **The known-mixer list is optional and external** (``known_mixer_addresses``,
  loaded from a file named in the environment, R7 — no addresses baked into
  source). A list is *metadata, not a conclusion*: matching it raises a score and
  emits an annotated finding, it never brands an address a mixer.

No secrets live here (R7). The known-list file path is an operational input, and
the file holds public address strings, not credentials.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

from core.contracts import EntityType, normalize_value

_TRUTHY = frozenset({"1", "true", "yes", "on"})


def _env_flag(name: str, default: bool) -> bool:
    raw = os.environ.get(name)
    if raw is None or not raw.strip():
        return default
    return raw.strip().lower() in _TRUTHY


def _load_known_mixers(path: Path) -> frozenset[str]:
    """Load and normalize a newline-delimited known-mixer address list.

    Blank lines and ``#`` comments are ignored. Each address is normalized with
    the shared Wallet rule so a listed address matches a traced one regardless of
    checksum casing. Assumes *path* is readable UTF-8; a read failure raises rather
    than silently yielding an empty list (a silently-empty list would disable the
    heuristic without anyone noticing).
    """
    lines = path.read_text(encoding="utf-8").splitlines()
    addresses: set[str] = set()
    for line in lines:
        candidate = line.strip()
        if not candidate or candidate.startswith("#"):
            continue
        addresses.add(normalize_value(EntityType.WALLET, candidate))
    return frozenset(addresses)


@dataclass(frozen=True)
class MixerConfig:
    """Runtime configuration for :class:`~modules.analysis.mixer.module.MixerModule`.

    * ``enable_common_input`` / ``enable_change_detection`` / ``enable_mixer_detection``
      — per-heuristic switches; a disabled heuristic emits nothing.
    * ``common_input_confidence`` — score for a common-input-ownership cluster (the
      classic, fairly strong heuristic). A CoinJoin-signature transaction is not
      down-weighted, it is EXCLUDED from this heuristic entirely (a known-false edge
      is withheld, not scored low), so there is no penalty knob — the suppression is
      structural, gated by ``coinjoin_min_inputs`` / ``coinjoin_min_outputs``.
    * ``change_confidence`` — score for a change-address inference (behavioural,
      weaker, clearly probabilistic).
    * ``mixer_confidence`` / ``known_mixer_confidence`` — scores for a structural
      mixing signal and for a configured-list match. A list match scores higher but
      is still probabilistic with an explicit limitations note.
    * ``coinjoin_min_inputs`` / ``coinjoin_min_outputs`` — the many-to-many
      structural signature threshold (fan-in AND fan-out both at least these).
    * ``uniform_output_min_count`` — how many equal-valued outputs constitute a
      uniform-output signature (only evaluable when per-output amounts are present;
      the crypto engine does not currently provide them — a declared dependency).
    * ``known_mixer_addresses`` — normalized addresses from the optional external
      list; empty disables the list heuristic (it then simply never matches).
    """

    enable_common_input: bool = True
    enable_change_detection: bool = True
    enable_mixer_detection: bool = True
    common_input_confidence: float = 0.6
    change_confidence: float = 0.4
    mixer_confidence: float = 0.5
    known_mixer_confidence: float = 0.7
    coinjoin_min_inputs: int = 3
    coinjoin_min_outputs: int = 3
    uniform_output_min_count: int = 3
    known_mixer_addresses: frozenset[str] = field(default_factory=frozenset)

    def __post_init__(self) -> None:
        """Reject an incoherent configuration loudly at construction."""
        for name in (
            "common_input_confidence",
            "change_confidence",
            "mixer_confidence",
            "known_mixer_confidence",
        ):
            value = getattr(self, name)
            if not 0.0 <= value <= 1.0:
                raise ValueError(f"{name} must be within [0, 1]; got {value!r}")
        if self.coinjoin_min_inputs < 2:
            raise ValueError("coinjoin_min_inputs must be >= 2")
        if self.coinjoin_min_outputs < 2:
            raise ValueError("coinjoin_min_outputs must be >= 2")
        if self.uniform_output_min_count < 2:
            raise ValueError("uniform_output_min_count must be >= 2")

    @classmethod
    def from_env(cls) -> MixerConfig:
        """Build config from the environment (R7). The known-list path is read from
        the environment; the file holds public addresses, never secrets."""
        known: frozenset[str] = frozenset()
        list_path = os.environ.get("MIXER_KNOWN_ADDRESSES_FILE")
        if list_path and list_path.strip():
            known = _load_known_mixers(Path(list_path.strip()))
        return cls(
            enable_common_input=_env_flag("MIXER_ENABLE_COMMON_INPUT", True),
            enable_change_detection=_env_flag("MIXER_ENABLE_CHANGE_DETECTION", True),
            enable_mixer_detection=_env_flag("MIXER_ENABLE_MIXER_DETECTION", True),
            common_input_confidence=float(os.environ.get("MIXER_COMMON_INPUT_CONFIDENCE", "0.6")),
            change_confidence=float(os.environ.get("MIXER_CHANGE_CONFIDENCE", "0.4")),
            mixer_confidence=float(os.environ.get("MIXER_MIXER_CONFIDENCE", "0.5")),
            known_mixer_confidence=float(os.environ.get("MIXER_KNOWN_MIXER_CONFIDENCE", "0.7")),
            coinjoin_min_inputs=int(os.environ.get("MIXER_COINJOIN_MIN_INPUTS", "3")),
            coinjoin_min_outputs=int(os.environ.get("MIXER_COINJOIN_MIN_OUTPUTS", "3")),
            uniform_output_min_count=int(os.environ.get("MIXER_UNIFORM_OUTPUT_MIN_COUNT", "3")),
            known_mixer_addresses=known,
        )
