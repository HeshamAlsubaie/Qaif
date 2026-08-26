"""Mixer / tumbler detection — structural signatures, never a bare verdict.

Mixing detection here emits *possible mixing activity*, always with a method
description and a limitations note, and never a bare "this is a mixer" claim. A
hop through a service does not implicate the service; a label, if applied, is an
annotation, not a new entity (per the §15 decision that rejected a CryptoService
entity type — so this module creates no entity for a mixer, only findings).

Three signals, in increasing specificity:

* **structural many-to-many** — high fan-in AND fan-out in one transaction. The
  amount-free CoinJoin/tumbler shape, computable from what the crypto engine
  provides. It is also produced by legitimate batching, consolidation, and
  payment processors, so it is only ever a *possible* signal.
* **uniform output amounts** — many equal-valued outputs, the stronger CoinJoin
  fingerprint. This needs *per-output amounts*, which the crypto engine does not
  currently record on Transaction entities. When they are absent the signal is
  reported as *undetermined* (a declared dependency), never guessed.
* **known-mixer address** — a transaction touches an address on the optional,
  externally-configured known-mixer list. A list is metadata, not proof.
"""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
from enum import StrEnum

from .config import MixerConfig
from .graph import CryptoSubgraph, TxRecord


class MixerSignalKind(StrEnum):
    """Which mixing signal a finding rests on (recorded on every signal)."""

    STRUCTURAL_MANY_TO_MANY = "structural-many-to-many"
    UNIFORM_OUTPUTS = "uniform-output-amounts"
    KNOWN_MIXER_LIST = "known-mixer-address"


_STRUCTURAL_LIMITATIONS = (
    "This is a structural pattern, not a determination: a high fan-in/fan-out transaction is the "
    "shape of a CoinJoin or tumbler, but legitimate batching, exchange consolidation, and payment "
    "processors produce the identical shape. It does not prove mixing and does not brand any "
    "address a mixer; a hop through such a transaction does not make any party to it a party to "
    "the case."
)

_UNIFORM_LIMITATIONS = (
    "Uniform output amounts strengthen a mixing hypothesis but do not confirm it: equal-valued "
    "outputs also arise from legitimate equal payouts and denominated withdrawals. This remains a "
    "possible-mixing signal with a confidence, not a determination that the transaction is a mix."
)

_KNOWN_LIST_LIMITATIONS = (
    "List membership is metadata, not a conclusion: known-mixer lists carry false positives, "
    "stale entries, and addresses reused for other purposes, and an address alone does not prove "
    "identity. A hop through a listed address does not implicate the listed service as a party to "
    "the case. Treat this as a lead to corroborate, never as proof."
)


@dataclass(frozen=True)
class MixerSignal:
    """One possible-mixing signal for one transaction, scored and caveated."""

    txid: str
    kind: MixerSignalKind
    confidence: float
    method_description: str
    limitations: str
    addresses: tuple[str, ...]


@dataclass(frozen=True)
class DetectionResult:
    """All mixing signals, plus whether an amount-based signal was undeterminable.

    ``amounts_unavailable`` is True when at least one transaction matched the
    structural shape but carried no per-output amounts, so the uniform-output
    signal could not be evaluated — a datum the crypto engine did not provide. The
    module surfaces this as a declared dependency rather than silently skipping it.
    """

    signals: tuple[MixerSignal, ...]
    amounts_unavailable: bool


def _uniform_output_amount(tx: TxRecord, config: MixerConfig) -> str | None:
    """Return an output amount shared by at least ``uniform_output_min_count``
    outputs of *tx*, or ``None`` if amounts are absent or no such amount exists."""
    if tx.output_amounts is None:
        return None
    counts = Counter(tx.output_amounts)
    for amount, count in counts.items():
        if count >= config.uniform_output_min_count:
            return amount
    return None


def detect_mixing(subgraph: CryptoSubgraph, config: MixerConfig) -> DetectionResult:
    """Scan the subgraph's transactions for possible-mixing signals.

    Emits at most one structural, one uniform-output, and any number of
    known-list signals per transaction (a transaction may touch several listed
    addresses). Deterministic: transactions are processed in bundle order and
    listed addresses in sorted order. Returns no signal for a clean transaction —
    the absence of a finding is itself honest, not a suppressed positive.
    """
    signals: list[MixerSignal] = []
    amounts_unavailable = False

    for tx in subgraph.transactions:
        fan_in, fan_out = len(tx.inputs), len(tx.outputs)
        structural = fan_in >= config.coinjoin_min_inputs and fan_out >= config.coinjoin_min_outputs
        if structural:
            signals.append(
                MixerSignal(
                    txid=tx.txid,
                    kind=MixerSignalKind.STRUCTURAL_MANY_TO_MANY,
                    confidence=config.mixer_confidence,
                    method_description=(
                        f"Transaction {tx.txid} has a many-to-many structure "
                        f"({fan_in} input node(s), {fan_out} output node(s)), the amount-free "
                        f"structural signature of a CoinJoin/tumbler. Detected from the "
                        f"transaction participants the crypto engine recorded; no chain data was "
                        f"re-fetched."
                    ),
                    limitations=_STRUCTURAL_LIMITATIONS,
                    addresses=tuple(sorted(set(tx.inputs) | set(tx.outputs))),
                )
            )
            uniform = _uniform_output_amount(tx, config)
            if tx.output_amounts is None:
                # The stronger uniform-amount test needs a datum the crypto engine
                # does not provide — declare it, never guess a uniform signal.
                amounts_unavailable = True
            elif uniform is not None:
                signals.append(
                    MixerSignal(
                        txid=tx.txid,
                        kind=MixerSignalKind.UNIFORM_OUTPUTS,
                        confidence=config.mixer_confidence,
                        method_description=(
                            f"Transaction {tx.txid} pays at least "
                            f"{config.uniform_output_min_count} outputs the identical amount "
                            f"{uniform}, the denominated-output fingerprint of a mixer/CoinJoin."
                        ),
                        limitations=_UNIFORM_LIMITATIONS,
                        addresses=tuple(sorted(set(tx.outputs))),
                    )
                )

        if config.known_mixer_addresses:
            participants = sorted(set(tx.inputs) | set(tx.outputs))
            listed = [a for a in participants if a in config.known_mixer_addresses]
            for address in listed:
                signals.append(
                    MixerSignal(
                        txid=tx.txid,
                        kind=MixerSignalKind.KNOWN_MIXER_LIST,
                        confidence=config.known_mixer_confidence,
                        method_description=(
                            f"Address {address} in transaction {tx.txid} matches the configured "
                            f"known-mixer address list. This is an annotation on the address, "
                            f"not a new entity, and not a determination of ownership."
                        ),
                        limitations=_KNOWN_LIST_LIMITATIONS,
                        addresses=(address,),
                    )
                )

    return DetectionResult(signals=tuple(signals), amounts_unavailable=amounts_unavailable)
