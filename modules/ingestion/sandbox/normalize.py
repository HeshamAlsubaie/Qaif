"""Normalize a Triage ``overview.json`` into QAIF entities, relationships, and findings.

Everything the sandbox reports is PROBABILISTIC (R4): the sandbox *observed* a behaviour in one
detonation of one sample — it did not prove a fact about the world. So every entity, relationship,
and finding this module emits carries a confidence and lands in the probabilistic tier, and every
finding is attributed to the Triage report it came from (the sample id + ``overview.json``), never
stated as a bare QAIF fact. "Triage observed the sample contact 1.2.3.4", not "1.2.3.4 is C2".

Mapped out of the documented ``overview.json`` shape (score / signatures / family tags /
``extracted[].config`` malware config / per-target ``iocs``):

* **entities** — the analyzed sample (``FileHash``); C2 hosts from ``extracted[].config.c2``;
  contacted hosts from ``targets[].iocs`` (IP/Domain/URL); dropped-file hashes; and mutexes.
* **relationships** — ``FileHash --CLASSIFIED_AS--> MalwareFamily`` per observed family, and
  ``FileHash --CONNECTED_TO--> host`` for each C2/contacted host the run observed.
* **findings** — one per signature (behaviour, with any MITRE ATT&CK ``ttp``), one per observed
  malware family, and an overall run summary — each citing the Triage report.

Parsing is defensive: Triage omits sections that did not fire, so every extractor tolerates a
missing/oddly-typed field and simply yields nothing rather than raising.
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from core.contracts import (
    Entity,
    EntityType,
    Evidence,
    Finding,
    Relationship,
    RelationshipType,
    normalize_value,
)

_METHOD_TEMPLATE = (
    "Behavioral sandbox detonation by Hatching Triage. Parsed from the sample's overview.json "
    "report (Triage sample id {sample_id!r}); every item is what Triage OBSERVED in one automated "
    "run, read from the report only — the raw sample is never downloaded to the workstation."
)
_LIMITATIONS = (
    "A sandbox result is probabilistic, not confirmed evidence: it reflects ONE automated "
    "detonation in ONE environment. Malware is evasion-aware — it may detect the sandbox and not "
    "run, or behave differently on a real host — so an absent behaviour is not proof of absence, "
    "and an observed C2/host/mutex is what THIS run saw, not proof the indicator is malicious in "
    "this case. Family labels are Triage's automated classification, not a vendor consensus. Every "
    "conclusion is attributed to the named Triage report and must be corroborated before it is "
    "treated as fact."
)


@dataclass
class _Subgraph:
    """Deduped probabilistic entities + relationships; every item carries the module confidence."""

    module_id: str
    evidence_id: str
    when: datetime
    confidence: float
    _entities: dict[tuple[str, str], Entity] = field(default_factory=dict)
    _order: list[tuple[str, str]] = field(default_factory=list)
    _rels: list[Relationship] = field(default_factory=list)

    def entity(self, entity_type: EntityType, value: str, **attributes: object) -> Entity | None:
        """Add (or fetch) a deduped entity; returns ``None`` for an empty/blank value."""
        if not value or not value.strip():
            return None
        key = (entity_type.value, normalize_value(entity_type, value))
        existing = self._entities.get(key)
        if existing is not None:
            return existing
        entity = Entity.model_validate(
            {
                "entity_type": entity_type,
                "value": value.strip(),
                "first_seen": self.when,
                "last_seen": self.when,
                "source_module": self.module_id,
                "confidence": self.confidence,
                "attributes": attributes,
            }
        )
        self._entities[key] = entity
        self._order.append(key)
        return entity

    def relate(self, source: Entity, target: Entity, rel_type: RelationshipType) -> None:
        self._rels.append(
            Relationship.model_validate(
                {
                    "source": source,
                    "target": target,
                    "relationship_type": rel_type,
                    "timestamp": self.when,
                    "confidence": self.confidence,
                    "source_module": self.module_id,
                    "evidence_id": self.evidence_id,
                }
            )
        )

    @property
    def entities(self) -> list[Entity]:
        return [self._entities[key] for key in self._order]

    @property
    def relationships(self) -> list[Relationship]:
        return list(self._rels)


def normalize_overview(
    overview: dict[str, Any],
    *,
    evidence: Evidence,
    module_id: str,
    confidence: float,
    when: datetime,
) -> tuple[list[Entity], list[Relationship], list[Finding]]:
    """Map a Triage ``overview.json`` to probabilistic entities, relationships, and findings.

    Returns ``([], [], [summary])`` for an empty report rather than raising — a run that observed
    nothing is itself a (weak) finding, not a failure.
    """
    graph = _Subgraph(module_id, evidence.evidence_id, when, confidence)
    sample_id = _sample_id(overview)
    method = _METHOD_TEMPLATE.format(sample_id=sample_id)

    sample_entity = _sample_entity(overview, graph)
    families = _observed_families(overview)
    family_entities = _family_entities(families, graph)
    if sample_entity is not None:
        for fam in family_entities:
            graph.relate(sample_entity, fam, RelationshipType.CLASSIFIED_AS)

    _map_network(overview, graph, sample_entity)
    _map_dropped(overview, graph)
    _map_mutexes(overview, graph)

    findings = _build_findings(
        overview, evidence, module_id, confidence, when, method, sample_id, families
    )
    return graph.entities, graph.relationships, findings


# -- entity extraction -------------------------------------------------------


def _sample_entity(overview: dict[str, Any], graph: _Subgraph) -> Entity | None:
    sample = overview.get("sample")
    if not isinstance(sample, dict):
        return None
    sha256 = sample.get("sha256")
    if not isinstance(sha256, str) or not sha256.strip():
        return None
    attributes: dict[str, Any] = {
        "role": "analyzed-sample",
        "triage_sample_id": _sample_id(overview),
    }
    for key in ("md5", "target", "size"):
        value = sample.get(key)
        if isinstance(value, (str, int)) and str(value).strip():
            attributes[key] = value
    return graph.entity(EntityType.FILE_HASH, sha256, **attributes)


def _map_network(overview: dict[str, Any], graph: _Subgraph, sample: Entity | None) -> None:
    """Emit C2 hosts (from malware config) and contacted hosts (from IOCs), linked to the sample."""
    for host in _c2_hosts(overview):
        entity = _host_entity(host, graph, role="c2")
        if entity is not None and sample is not None:
            graph.relate(sample, entity, RelationshipType.CONNECTED_TO)
    for host in _contacted_hosts(overview):
        entity = _host_entity(host, graph, role="contacted")
        if entity is not None and sample is not None:
            graph.relate(sample, entity, RelationshipType.CONNECTED_TO)


def _host_entity(value: str, graph: _Subgraph, *, role: str) -> Entity | None:
    classified = _classify_host(value)
    if classified is None:
        return None
    entity_type, cleaned = classified
    return graph.entity(entity_type, cleaned, role=role, observed_by="Triage")


def _c2_hosts(overview: dict[str, Any]) -> list[str]:
    """C2 endpoints from each ``extracted[].config.c2`` list (malware configuration)."""
    hosts: list[str] = []
    for extracted in _as_list(overview.get("extracted")):
        config = extracted.get("config") if isinstance(extracted, dict) else None
        if not isinstance(config, dict):
            continue
        for value in _as_str_list(config.get("c2")):
            hosts.append(value)
    return hosts


def _contacted_hosts(overview: dict[str, Any]) -> list[str]:
    """Contacted IP/domain/URL indicators from every target's ``iocs`` block."""
    hosts: list[str] = []
    blocks = [overview.get("iocs")]
    blocks.extend(t.get("iocs") for t in _as_list(overview.get("targets")) if isinstance(t, dict))
    for block in blocks:
        if not isinstance(block, dict):
            continue
        for key in ("ips", "domains", "urls"):
            hosts.extend(_as_str_list(block.get(key)))
    return hosts


def _map_dropped(overview: dict[str, Any], graph: _Subgraph) -> None:
    """Dropped-file hashes from a ``dropped`` list (each ``{sha256, md5?, name?}``)."""
    for dropped in _as_list(overview.get("dropped")):
        if not isinstance(dropped, dict):
            continue
        sha256 = dropped.get("sha256")
        if not isinstance(sha256, str) or not sha256.strip():
            continue
        attributes: dict[str, Any] = {"role": "dropped-file", "observed_by": "Triage"}
        for key in ("md5", "name"):
            value = dropped.get(key)
            if isinstance(value, str) and value.strip():
                attributes[key] = value
        graph.entity(EntityType.FILE_HASH, sha256, **attributes)


def _map_mutexes(overview: dict[str, Any], graph: _Subgraph) -> None:
    """Mutex names from each ``extracted[].config`` (``mutex`` / ``mutexes``)."""
    for extracted in _as_list(overview.get("extracted")):
        config = extracted.get("config") if isinstance(extracted, dict) else None
        if not isinstance(config, dict):
            continue
        for value in _as_str_list(config.get("mutex")) + _as_str_list(config.get("mutexes")):
            graph.entity(EntityType.MUTEX, value, role="mutex", observed_by="Triage")


# -- family + findings -------------------------------------------------------


def _observed_families(overview: dict[str, Any]) -> list[str]:
    """Distinct malware-family labels from analysis / targets / extracted config."""
    names: list[str] = []
    seen: set[str] = set()

    def add(raw: Any) -> None:  # noqa: ANN401 (family field is str|list across sections)
        for name in _as_str_list(raw):
            key = name.lower()
            if key not in seen:
                seen.add(key)
                names.append(name)

    analysis = overview.get("analysis")
    if isinstance(analysis, dict):
        add(analysis.get("family"))
    for target in _as_list(overview.get("targets")):
        if isinstance(target, dict):
            add(target.get("family"))
    for extracted in _as_list(overview.get("extracted")):
        config = extracted.get("config") if isinstance(extracted, dict) else None
        if isinstance(config, dict):
            add(config.get("family"))
    return names


def _family_entities(families: list[str], graph: _Subgraph) -> list[Entity]:
    entities: list[Entity] = []
    for family in families:
        entity = graph.entity(
            EntityType.MALWARE_FAMILY,
            family,
            assigned_by=["Triage"],
            basis="Triage automated family classification",
        )
        if entity is not None:
            entities.append(entity)
    return entities


def _signatures(overview: dict[str, Any]) -> list[dict[str, Any]]:
    sigs: list[dict[str, Any]] = []
    seen: set[str] = set()
    blocks = [overview.get("signatures")]
    blocks.extend(
        t.get("signatures") for t in _as_list(overview.get("targets")) if isinstance(t, dict)
    )
    for block in blocks:
        for sig in _as_list(block):
            if not isinstance(sig, dict):
                continue
            label = sig.get("name") or sig.get("label")
            if not isinstance(label, str) or not label.strip():
                continue
            if label in seen:
                continue
            seen.add(label)
            sigs.append(sig)
    return sigs


def _build_findings(
    overview: dict[str, Any],
    evidence: Evidence,
    module_id: str,
    confidence: float,
    when: datetime,
    method: str,
    sample_id: str,
    families: list[str],
) -> list[Finding]:
    findings: list[Finding] = [
        _summary_finding(
            overview, evidence, module_id, confidence, when, method, sample_id, families
        )
    ]
    for family in families:
        findings.append(
            _finding(
                summary=(
                    f"Triage OBSERVED behaviour consistent with the {family!r} malware family in "
                    f"sample {sample_id} (automated classification). An indicator from one "
                    f"detonation, not a confirmed attribution."
                ),
                evidence=evidence,
                module_id=module_id,
                confidence=confidence,
                when=when,
                method=method,
            )
        )
    for sig in _signatures(overview):
        findings.append(
            _signature_finding(sig, evidence, module_id, confidence, when, method, sample_id)
        )
    return findings


def _summary_finding(
    overview: dict[str, Any],
    evidence: Evidence,
    module_id: str,
    confidence: float,
    when: datetime,
    method: str,
    sample_id: str,
    families: list[str],
) -> Finding:
    score = _score(overview)
    fam = ", ".join(families) if families else "no family label"
    summary = (
        f"Triage sandbox report {sample_id}: score {score}, families [{fam}]. This is a "
        f"probabilistic behavioral observation from ONE automated detonation — an indicator, not "
        f"confirmed evidence, and attributed entirely to this Triage report."
    )
    return _finding(
        summary=summary,
        evidence=evidence,
        module_id=module_id,
        confidence=confidence,
        when=when,
        method=method,
    )


def _signature_finding(
    sig: dict[str, Any],
    evidence: Evidence,
    module_id: str,
    confidence: float,
    when: datetime,
    method: str,
    sample_id: str,
) -> Finding:
    label = sig.get("name") or sig.get("label")
    ttp = ", ".join(_as_str_list(sig.get("ttp")))
    desc = sig.get("desc")
    desc_part = f" {desc}" if isinstance(desc, str) and desc.strip() else ""
    ttp_part = f" MITRE ATT&CK: {ttp}." if ttp else ""
    summary = (
        f"Triage signature fired in sample {sample_id}: {label!r}.{desc_part}{ttp_part} An "
        f"observed behaviour from one detonation, attributed to this Triage report — not a "
        f"confirmed fact."
    )
    return _finding(
        summary=summary,
        evidence=evidence,
        module_id=module_id,
        confidence=confidence,
        when=when,
        method=method,
    )


def _finding(
    *,
    summary: str,
    evidence: Evidence,
    module_id: str,
    confidence: float,
    when: datetime,
    method: str,
) -> Finding:
    return Finding.model_validate(
        {
            "summary": summary,
            "timestamp": when,
            "evidence_id": evidence.evidence_id,
            "module_id": module_id,
            "output_type": "probabilistic",
            "confidence": confidence,
            "method_description": method,
            "limitations": _LIMITATIONS,
        }
    )


# -- small tolerant helpers --------------------------------------------------


def _classify_host(value: str) -> tuple[EntityType, str] | None:
    """Classify a network indicator as URL / IP / Domain, stripping a trailing port. No guessing."""
    candidate = value.strip()
    if not candidate:
        return None
    if "://" in candidate:
        return (EntityType.URL, candidate)
    host = candidate
    # Strip a trailing :port only when it is not part of an IPv6 literal (which has many colons).
    if candidate.count(":") == 1:
        left, _, right = candidate.partition(":")
        if right.isdigit():
            host = left
    try:
        ipaddress.ip_address(host)
    except ValueError:
        if "." in host and " " not in host:
            return (EntityType.DOMAIN, host)
        return None
    return (EntityType.IP, host)


def _sample_id(overview: dict[str, Any]) -> str:
    sample = overview.get("sample")
    if isinstance(sample, dict):
        value = sample.get("id")
        if isinstance(value, str) and value.strip():
            return value.strip()
    value = overview.get("id")
    return value.strip() if isinstance(value, str) and value.strip() else "unknown"


def _score(overview: dict[str, Any]) -> Any:  # noqa: ANN401 (score may be int|None across report versions)
    for block in (overview.get("analysis"), overview.get("sample"), overview):
        if isinstance(block, dict) and isinstance(block.get("score"), int):
            return block["score"]
    return "n/a"


def _as_list(value: Any) -> list[Any]:  # noqa: ANN401 (tolerant of missing/oddly-typed sections)
    return value if isinstance(value, list) else []


def _as_str_list(value: Any) -> list[str]:  # noqa: ANN401 (field may be str|list|None)
    if isinstance(value, str):
        return [value.strip()] if value.strip() else []
    if isinstance(value, list):
        return [item.strip() for item in value if isinstance(item, str) and item.strip()]
    return []
