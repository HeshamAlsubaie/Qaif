"""Reading the crypto subgraph this module interprets — never re-fetching it.

This module is a *correlation engine over existing facts*: it consumes the Wallet
and Transaction entities and FUNDED relationships the crypto engine (3.1) already
placed in the case, and adds interpretation. It does not touch a block explorer.

The plugin contract hands a module a verified *copy* of evidence at ``copy_path``
(R1) and nothing else — a module never reaches into the database. So the
orchestrator serializes the case's crypto subgraph into that copy, exactly as the
crypto module is handed a small reference file. The bundle is::

    {"entities": [<Entity JSON>, ...], "relationships": [<Relationship JSON>, ...]}

i.e. ``model_dump(mode="json")`` of the case's crypto Wallet/Transaction entities
and FUNDED edges. :class:`CryptoSubgraph` reconstructs them through the shared
contract (so normalization and every invariant are re-applied on the way in) and
exposes exactly the projection the heuristics need: per-transaction input/output
*wallet nodes* and the address-occurrence statistics.

A transaction's raw input/output *address list* may name addresses the crypto
engine did not surface as Wallet nodes (a co-input that was never expanded). Those
are recorded in :attr:`CryptoSubgraph.unresolved_addresses` and are **not**
clustered — clustering an address with no node would mean fabricating a node, and
this module adds no new chain entities. That gap is a declared dependency on the
crypto engine's node coverage, surfaced by the module, never silently papered over.
"""

from __future__ import annotations

import json
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any

from core.contracts import Entity, EntityType, Relationship, normalize_value

from .errors import GraphInputError


@dataclass(frozen=True)
class TxRecord:
    """A transaction projected to just what the heuristics read.

    ``inputs`` / ``outputs`` are the *normalized wallet-node* addresses on each
    side — i.e. transaction participants that exist as Wallet entities in the
    subgraph, deduplicated with discovery order preserved. ``output_amounts`` is
    the per-output amount list when the source provided it, else ``None`` (the
    crypto engine currently does not, so uniform-amount analysis declares that as a
    missing datum rather than guessing).
    """

    txid: str
    chain: str
    timestamp: datetime
    original_tz: str
    inputs: tuple[str, ...]
    outputs: tuple[str, ...]
    output_amounts: tuple[str, ...] | None


@dataclass(frozen=True)
class AddressStats:
    """How often each normalized address appears as a tx input / output.

    Used by change-address detection: a single-use fresh output behaves
    differently from a reused address. Occurrence is counted over *wallet-node*
    participants only (the same population clustering runs on).
    """

    input_txs: dict[str, int] = field(default_factory=lambda: defaultdict(int))
    output_txs: dict[str, int] = field(default_factory=lambda: defaultdict(int))

    def output_only_once(self, address: str) -> bool:
        """Whether *address* is a single-use output (appears as an output in exactly
        one transaction and never as an input) — the fresh-change fingerprint."""
        return self.output_txs.get(address, 0) == 1 and self.input_txs.get(address, 0) == 0

    def is_reused(self, address: str) -> bool:
        """Whether *address* appears in more than one transaction on either side."""
        return (self.input_txs.get(address, 0) + self.output_txs.get(address, 0)) > 1


class CryptoSubgraph:
    """The crypto entities/relationships this module interprets, already parsed.

    Construct with :meth:`from_bundle` (from the serialized copy) or directly from
    reconstructed contract objects (tests). Exposes the wallet-node population, the
    projected transactions, and the address-occurrence statistics.
    """

    def __init__(self, entities: list[Entity], relationships: list[Relationship]) -> None:
        self._wallets: dict[str, Entity] = {}
        transaction_entities: list[Entity] = []
        for entity in entities:
            if entity.entity_type is EntityType.WALLET:
                # Keep the first node seen for a given normalized address; the
                # subgraph should already be deduplicated, but never merge two.
                self._wallets.setdefault(entity.normalized_value, entity)
            elif entity.entity_type is EntityType.TRANSACTION:
                transaction_entities.append(entity)
        self._relationships = relationships
        self._unresolved: set[str] = set()
        self._transactions = self._project_transactions(transaction_entities)
        self._stats = self._compute_stats(self._transactions)

    # -- construction --------------------------------------------------------

    @classmethod
    def from_bundle(cls, path: Path) -> CryptoSubgraph:
        """Parse the serialized crypto subgraph bundle at *path* (a verified copy).

        Raises :class:`GraphInputError` if the file is missing, empty, not the
        expected ``{"entities": [...], "relationships": [...]}`` JSON object, or
        carries no crypto entities to interpret.
        """
        if not path.is_file():
            raise GraphInputError("crypto subgraph bundle is missing; expected a serialized copy")
        text = path.read_text(encoding="utf-8", errors="replace").strip()
        if not text:
            raise GraphInputError("crypto subgraph bundle is empty; expected entities to interpret")
        try:
            payload = json.loads(text)
        except json.JSONDecodeError as exc:
            raise GraphInputError(f"crypto subgraph bundle is not valid JSON: {exc}") from exc
        if not isinstance(payload, dict):
            raise GraphInputError("crypto subgraph bundle must be a JSON object with 'entities'")
        entities = cls._parse_entities(payload.get("entities"))
        relationships = cls._parse_relationships(payload.get("relationships"))
        if not entities:
            raise GraphInputError("crypto subgraph bundle carries no entities to interpret")
        return cls(entities, relationships)

    @staticmethod
    def _parse_entities(raw: Any) -> list[Entity]:  # noqa: ANN401 (arbitrary JSON input)
        if raw is None:
            return []
        if not isinstance(raw, list):
            raise GraphInputError("'entities' must be a list of entity objects")
        return [Entity.model_validate(item) for item in raw]

    @staticmethod
    def _parse_relationships(raw: Any) -> list[Relationship]:  # noqa: ANN401 (arbitrary JSON)
        if raw is None:
            return []
        if not isinstance(raw, list):
            raise GraphInputError("'relationships' must be a list of relationship objects")
        return [Relationship.model_validate(item) for item in raw]

    # -- projection ----------------------------------------------------------

    def _project_transactions(self, transaction_entities: list[Entity]) -> list[TxRecord]:
        records: list[TxRecord] = []
        for entity in transaction_entities:
            attributes = entity.attributes
            inputs = self._node_addresses(attributes.get("input_addresses"))
            outputs = self._node_addresses(attributes.get("output_addresses"))
            chain = attributes.get("chain")
            records.append(
                TxRecord(
                    txid=entity.value,
                    chain=str(chain) if isinstance(chain, str) else "",
                    timestamp=entity.first_seen,
                    original_tz=entity.first_seen_original_tz,
                    inputs=inputs,
                    outputs=outputs,
                    output_amounts=self._output_amounts(attributes.get("output_amounts")),
                )
            )
        return records

    def _node_addresses(self, raw: Any) -> tuple[str, ...]:  # noqa: ANN401 (attribute value)
        """Normalize an address list, keep only those with a Wallet node, dedupe.

        Addresses without a Wallet node in the subgraph are recorded as unresolved
        (a declared gap) and dropped — this module clusters only real nodes.
        """
        if not isinstance(raw, list):
            return ()
        ordered: list[str] = []
        seen: set[str] = set()
        for value in raw:
            if not isinstance(value, str) or not value.strip():
                continue
            normalized = normalize_value(EntityType.WALLET, value)
            if normalized not in self._wallets:
                self._unresolved.add(normalized)
                continue
            if normalized not in seen:
                seen.add(normalized)
                ordered.append(normalized)
        return tuple(ordered)

    @staticmethod
    def _output_amounts(raw: Any) -> tuple[str, ...] | None:  # noqa: ANN401 (attribute value)
        if not isinstance(raw, list) or not raw:
            return None
        if not all(isinstance(value, (str, int, float)) for value in raw):
            return None
        return tuple(str(value) for value in raw)

    @staticmethod
    def _compute_stats(transactions: list[TxRecord]) -> AddressStats:
        stats = AddressStats()
        for tx in transactions:
            for address in set(tx.inputs):
                stats.input_txs[address] += 1
            for address in set(tx.outputs):
                stats.output_txs[address] += 1
        return stats

    # -- accessors -----------------------------------------------------------

    @property
    def transactions(self) -> list[TxRecord]:
        """The projected transactions, in bundle order (deterministic)."""
        return self._transactions

    @property
    def stats(self) -> AddressStats:
        """Address-occurrence statistics over the wallet-node population."""
        return self._stats

    @property
    def unresolved_addresses(self) -> frozenset[str]:
        """Normalized addresses named in transactions but lacking a Wallet node.

        Non-empty means some transaction participants were not clustered because
        the crypto engine did not surface them as nodes — a declared dependency,
        not a silent omission.
        """
        return frozenset(self._unresolved)

    def wallet(self, normalized: str) -> Entity:
        """The Wallet entity for a normalized address (must be a known node)."""
        return self._wallets[normalized]

    def has_wallet(self, normalized: str) -> bool:
        """Whether a Wallet node exists for *normalized*."""
        return normalized in self._wallets
