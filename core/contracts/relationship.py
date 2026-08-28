"""The Relationship model — a typed, evidence-backed edge between two entities."""

from __future__ import annotations

from datetime import datetime
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from .common import fill_zone_provenance, require_utc, validate_confidence
from .entity import Entity


class RelationshipType(StrEnum):
    """The typed relationships correlation may express."""

    RESOLVED_TO = "RESOLVED_TO"
    CONNECTED_TO = "CONNECTED_TO"
    SENT_FROM = "SENT_FROM"
    CONTROLS = "CONTROLS"
    FUNDED = "FUNDED"
    EXECUTED_ON = "EXECUTED_ON"
    AUTHENTICATED_AS = "AUTHENTICATED_AS"
    ATTRIBUTED_TO = "ATTRIBUTED_TO"
    # A self-reported claim (e.g. a ransomware group listing a victim on its leak
    # site): source claims target. Distinct from ATTRIBUTED_TO, which is reserved
    # for scored attribution of observed activity to an actor (Prompt 4.3) — a
    # leak-site listing is an unverified assertion, not proven attribution.
    CLAIMED = "CLAIMED"
    # A probabilistic inference that two identifiers are co-owned/co-controlled
    # (e.g. address clustering by the mixer module, Prompt 3.2). Deliberately an
    # EDGE, never a merge: the two endpoints stay separate, independently visible
    # nodes so the inference is overturnable — a destroyed distinction cannot be
    # recovered in court. Always probabilistic (it carries a confidence), and the
    # producing heuristic + its limitations are recorded on the accompanying Finding.
    CLUSTERED_WITH = "CLUSTERED_WITH"
    # A contract's deployer created it: deployer --DEPLOYED--> contract Wallet, with
    # the creation transaction hash as the edge's evidence_id (contract module, Prompt
    # 3.4). On-chain, immutable provenance of the contract's existence.
    DEPLOYED = "DEPLOYED"
    # A proxy contract delegates its logic to an implementation contract: proxy
    # --PROXIES--> implementation Wallet (contract module, Prompt 3.4). A proxy hides
    # its real code behind another address; surfacing that link is the forensic point.
    # Time-of-observation: a proxy's implementation can be changed later, so the edge
    # is probabilistic and its limitations are recorded on the accompanying Finding.
    PROXIES = "PROXIES"
    # A file (FileHash) is labelled as belonging to a malware family by a named
    # threat-intel source: FileHash --CLASSIFIED_AS--> MalwareFamily (classifier module,
    # Prompt 3.5). Always probabilistic — the label is a third-party source's assignment
    # (a MalwareBazaar signature or a VirusTotal vendor consensus), not confirmed fact:
    # vendor detection is noisy and family naming is unstandardized across vendors, so the
    # assigning source and its basis are recorded on the edge/entity and the accompanying
    # Finding, and the confidence reflects whether the sources agree.
    CLASSIFIED_AS = "CLASSIFIED_AS"
    # A passive-OSINT indicator (an IP or Domain) is associated with a threat-intel object
    # — e.g. a MalwareFamily named by an AlienVault OTX pulse: indicator --ASSOCIATED_WITH-->
    # MalwareFamily (osint module, Prompt 3.5/C3). Always probabilistic: the association is a
    # third-party feed's assertion (a community pulse), not confirmed activity, so the naming
    # source and its basis are recorded on the edge/entity and the accompanying Finding, and
    # the confidence reflects how many sources assert it. Distinct from CLASSIFIED_AS, which
    # is a file's malware-family LABEL; this is a looser "seen alongside in a feed" link.
    ASSOCIATED_WITH = "ASSOCIATED_WITH"
    # A CORRELATION-LAYER edge, never emitted by an ingestion/analysis module: the graph-build
    # (correlation.graph, Prompt 4.1) links two WEAK-identity nodes (org/actor/family/alias
    # names) that share a normalized value. A shared name is NOT proof of identity, so the two
    # nodes are deliberately kept SEPARATE and joined by this probabilistic SAME_AS rather than
    # merged — the merge would be irreversible and a name collision ("Acme" vs "Acme") could not
    # then be undone. Always probabilistic (carries a confidence), with method_description="name
    # match across sources" and limitations noting a human must confirm/reject it.
    SAME_AS = "SAME_AS"
    # A CORRELATION-LAYER inference edge, never emitted by an ingestion/analysis module: the
    # attribution engine (correlation.attribution, Prompt 4.3) links two entities it infers are
    # PROBABLY related from converging structural/temporal signals (a shared strong-identity
    # entity, a SAME_AS proximity, timeline co-occurrence, shared evidence). ALWAYS probabilistic
    # (tier=probabilistic, never confirmed) and machine-inferred: it carries its confidence,
    # signals, and an awaits-human-review marker (R6). It is deliberately queryably separate from
    # confirmed edges — a confirmed-only query excludes every CORRELATED_WITH — and a human
    # promotes or rejects it; this module has no promotion path and writes nothing confirmed.
    CORRELATED_WITH = "CORRELATED_WITH"


class Relationship(BaseModel):
    """A directed edge from ``source`` to ``target``.

    Every relationship must cite the evidence it derives from — a relationship
    with no ``evidence_id`` fails validation (provenance is mandatory).
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    source: Entity
    target: Entity
    relationship_type: RelationshipType
    timestamp: datetime
    timestamp_original_tz: str = Field(min_length=1)
    confidence: float | None = None
    source_module: str = Field(min_length=1)
    evidence_id: str = Field(min_length=1)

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
