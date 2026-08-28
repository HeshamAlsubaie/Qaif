"""The pure report renderer: an assembled :class:`CaseData` -> the canonical report document.

NO database dependency, so every court-defensibility rule is unit-testable in memory:

* **R4 tier separation** — confirmed and probabilistic findings go to DISTINCT sections; a
  probabilistic item never enters the confirmed section.
* **Every claim cites evidence** — each finding/entity/relationship/timeline event/correlation
  carries the evidence ids it rests on, filtered to evidence that actually exists in the manifest.
* **Citation enforcement** — a CONFIRMED finding with no traceable citation is a REPORT ERROR: it is
  removed from the confirmed section and recorded in ``report_errors``, never emitted as confirmed.
* **Unsupported visibility** — anything that cannot be traced to evidence (an orphan entity, an
  edge whose evidence is missing) is flagged ``supported: false`` and listed in ``unsupported`` —
  never presented as grounded.
* **AI + ambiguity honesty** — AI suggestions are a separate marked section (R6); timeline
  ambiguities are shown, not hidden.

The result is wrapped with a reproducible integrity hash (see :mod:`.canonical`).
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from .canonical import attach_integrity
from .models import (
    CaseData,
    CorrelationItem,
    EvidenceItem,
    FindingItem,
    ReportMeta,
)

SCHEMA_VERSION = "1.0"

# The standing court-report disclaimers per section.
_AI_NOTICE = (
    "AI-GENERATED, UNVERIFIED — NOT EVIDENCE. These are a generative model's suggestions awaiting "
    "human review (R6); they are never findings and are never presented as fact. A suggestion "
    "enters the case only after explicit human approval, recorded with the approver's identity."
)
_PROBABILISTIC_NOTICE = (
    "PROBABILISTIC — not confirmed evidence (R4). Each item carries a confidence and its basis; it "
    "is a lead, physically separated from the confirmed findings, never to be read as established "
    "fact."
)
_CORRELATION_NOTICE = (
    "MACHINE-INFERRED correlations (probabilistic, awaiting human review). Each is a probable link "
    "from converging structural/temporal signals, never a confirmed relationship."
)


def _iso(value: datetime | None) -> str | None:
    return value.astimezone(UTC).isoformat() if value is not None else None


def _cited(candidate: tuple[int, ...], available: set[int]) -> tuple[int, ...]:
    """The candidate evidence ids present in the case manifest, sorted + de-duplicated."""
    return tuple(sorted(set(candidate) & available))


def build_report(data: CaseData, meta: ReportMeta) -> dict[str, Any]:
    """Render *data* into the canonical, integrity-hashed report document (court-defensible)."""
    available = {item.evidence_id for item in data.evidence}
    report_errors: list[dict[str, Any]] = []
    unsupported: list[dict[str, Any]] = []

    confirmed = _confirmed_findings(data, available, report_errors)
    probabilistic = _probabilistic_findings(data, available, unsupported)
    entities = _entities(data, available, unsupported)
    relationships = _relationships(data, available, unsupported)
    timeline = _timeline(data, available)
    correlations = _correlations(data, available)
    ai_suggestions = _ai_suggestions(data)

    body: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "report": {
            "case": _case(data),
            "generation": _generation(meta),
            "evidence_manifest": [
                _evidence(item) for item in _sorted(data.evidence, "evidence_id")
            ],
            "findings": {
                "confirmed": confirmed,
                "probabilistic_notice": _PROBABILISTIC_NOTICE,
                "probabilistic": probabilistic,
            },
            "entities": entities,
            "relationships": relationships,
            "timeline": timeline,
            "correlations": {"notice": _CORRELATION_NOTICE, "items": correlations},
            "ai_suggestions": {"notice": _AI_NOTICE, "items": ai_suggestions},
            "audit_summary": _audit(data),
            "report_errors": report_errors,
            "unsupported": unsupported,
            "statistics": {
                "evidence_count": len(data.evidence),
                "confirmed_findings": len(confirmed),
                "probabilistic_findings": len(probabilistic),
                "entities": len(entities),
                "relationships": len(relationships),
                "timeline_events": len(timeline["events"]),
                "timeline_ambiguities": len(timeline["ambiguities"]),
                "correlations": len(correlations),
                "ai_suggestions": len(ai_suggestions),
                "audit_actions": data.audit and len(data.audit) or 0,
                "report_errors": len(report_errors),
                "unsupported": len(unsupported),
            },
        },
    }
    return attach_integrity(body)


def _sorted(items: tuple[Any, ...], attr: str) -> list[Any]:
    return sorted(items, key=lambda i: getattr(i, attr))


# -- sections ---------------------------------------------------------------


def _case(data: CaseData) -> dict[str, Any]:
    case = data.case
    return {
        "case_id": case.case_id,
        "case_number": case.case_number,
        "title": case.title,
        "status": case.status,
        "classification": case.classification,
        "opened_at": _iso(case.opened_at),
        "opened_by": case.opened_by,
        "closed_at": _iso(case.closed_at),
    }


def _generation(meta: ReportMeta) -> dict[str, Any]:
    return {
        "generated_at": _iso(meta.generated_at),
        "generated_at_original_tz": meta.generated_at_original_tz,
        "qaif_version": meta.qaif_version,
        "qaif_commit": meta.qaif_commit,
        "module_id": meta.module_id,
        "module_version": meta.module_version,
        "tags": dict(sorted(meta.tags.items())),
    }


def _evidence(item: EvidenceItem) -> dict[str, Any]:
    return {
        "evidence_id": item.evidence_id,
        "original_filename": item.original_filename,
        "evidence_type": item.evidence_type,
        "sha256": item.sha256,
        "size_bytes": item.size_bytes,
        "source": item.source,
        "acquired_at": _iso(item.acquired_at),
        "acquired_at_original_tz": item.acquired_at_original_tz,
        "acquired_by": item.acquired_by,
        "storage_version_id": item.storage_version_id,
        "custody_verified": item.custody_verified,
        "custody_error": item.custody_error,
        "custody_chain": [
            {
                "sequence": entry.sequence,
                "action": entry.action,
                "actor": entry.actor,
                "recorded_at": _iso(entry.recorded_at),
                "details": entry.details,
                "prev_hash": entry.prev_hash,
                "entry_hash": entry.entry_hash,
            }
            for entry in item.custody_chain
        ],
    }


def _finding_dict(finding: FindingItem, cited: tuple[int, ...], tier: str) -> dict[str, Any]:
    out: dict[str, Any] = {
        "finding_id": finding.finding_id,
        "tier": tier,
        "module_id": finding.module_id,
        "severity": finding.severity,
        "title": finding.title,
        "description": finding.description,
        "observed_at": _iso(finding.observed_at),
        "observed_at_original_tz": finding.observed_at_original_tz,
        "cited_evidence_ids": list(cited),
    }
    if tier == "probabilistic":
        out["confidence"] = finding.confidence
        out["method_description"] = finding.method_description
        out["limitations"] = finding.limitations
        out["supported"] = bool(cited)
    return out


def _confirmed_findings(
    data: CaseData, available: set[int], errors: list[dict[str, Any]]
) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for finding in _sorted(data.confirmed_findings, "finding_id"):
        cited = _cited(finding.cited_evidence_ids, available)
        if not cited:
            # R4: a confirmed claim with no traceable citation is a REPORT ERROR, never emitted
            # as confirmed.
            errors.append(
                {
                    "kind": "confirmed_finding_without_citation",
                    "finding_id": finding.finding_id,
                    "title": finding.title,
                    "detail": (
                        "a confirmed finding must cite at least one evidence item that exists in "
                        "the manifest; excluded from the confirmed section (R4)"
                    ),
                }
            )
            continue
        out.append(_finding_dict(finding, cited, "confirmed"))
    return out


def _probabilistic_findings(
    data: CaseData, available: set[int], unsupported: list[dict[str, Any]]
) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for finding in _sorted(data.probabilistic_findings, "finding_id"):
        cited = _cited(finding.cited_evidence_ids, available)
        if not cited:
            unsupported.append(
                {
                    "kind": "probabilistic_finding",
                    "ref": finding.finding_id,
                    "detail": "no traceable evidence — shown but marked unsupported",
                }
            )
        out.append(_finding_dict(finding, cited, "probabilistic"))
    return out


def _entities(
    data: CaseData, available: set[int], unsupported: list[dict[str, Any]]
) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for entity in _sorted(data.entities, "entity_id"):
        cited = _cited(entity.cited_evidence_ids, available)
        supported = bool(cited)
        if not supported:
            unsupported.append(
                {
                    "kind": "entity",
                    "ref": entity.entity_id,
                    "entity_type": entity.entity_type,
                    "detail": "orphan — no derivable evidence back-reference (UNSUPPORTED)",
                }
            )
        out.append(
            {
                "entity_id": entity.entity_id,
                "entity_type": entity.entity_type,
                "value": entity.value,
                "normalized_value": entity.normalized_value,
                "tier": entity.tier,
                "cited_evidence_ids": list(cited),
                "supported": supported,
            }
        )
    return out


def _relationships(
    data: CaseData, available: set[int], unsupported: list[dict[str, Any]]
) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for rel in _sorted(data.relationships, "relationship_id"):
        supported = rel.evidence_id in available
        if not supported:
            unsupported.append(
                {
                    "kind": "relationship",
                    "ref": rel.relationship_id,
                    "detail": f"cited evidence {rel.evidence_id} not in manifest (UNSUPPORTED)",
                }
            )
        out.append(
            {
                "relationship_id": rel.relationship_id,
                "rel_type": rel.rel_type,
                "source_entity_id": rel.source_entity_id,
                "target_entity_id": rel.target_entity_id,
                "tier": rel.tier,
                "confidence": rel.confidence,
                "cited_evidence_ids": [rel.evidence_id] if supported else [],
                "supported": supported,
            }
        )
    return out


def _timeline(data: CaseData, available: set[int]) -> dict[str, Any]:
    events = [
        {
            "event_key": event.event_key,
            "utc": _iso(event.utc),
            "original_tz": event.original_tz,
            "original_local": event.original_local,
            "tz_assumed": event.tz_assumed,
            "precision": event.precision,
            "source_module": event.source_module,
            "event_kind": event.event_kind,
            "entity_ids": list(event.entity_ids),
            "cited_evidence_ids": list(_cited(event.cited_evidence_ids, available)),
        }
        for event in sorted(data.timeline_events, key=lambda e: (e.utc, e.event_key))
    ]
    ambiguities = [
        {
            "kind": amb.kind,
            "summary": amb.summary,
            "confidence": amb.confidence,
            "event_keys": list(amb.event_keys),
            "entity_ids": list(amb.entity_ids),
        }
        for amb in sorted(data.timeline_ambiguities, key=lambda a: (a.kind, a.event_keys))
    ]
    return {"summary": data.timeline_summary, "events": events, "ambiguities": ambiguities}


def _correlations(data: CaseData, available: set[int]) -> list[dict[str, Any]]:
    def key(item: CorrelationItem) -> tuple[str, str]:
        return (item.source_key, item.target_key)

    return [
        {
            "source_key": item.source_key,
            "target_key": item.target_key,
            "source_entity": item.source_entity,
            "target_entity": item.target_entity,
            "signal_kinds": list(item.signal_kinds),
            "independent_signal_count": item.independent_signal_count,
            "single_signal": item.single_signal,
            "confidence": item.confidence,
            "cited_evidence_ids": list(_cited(item.cited_evidence_ids, available)),
            "machine_inferred": True,
            "awaits_human_review": True,
        }
        for item in sorted(data.correlations, key=key)
    ]


def _ai_suggestions(data: CaseData) -> list[dict[str, Any]]:
    return [
        {
            "suggestion_id": suggestion.suggestion_id,
            "provider": suggestion.provider,
            "model_name": suggestion.model_name,
            "output_text": suggestion.output_text,
            "reasoning": suggestion.reasoning,
            "output_type": suggestion.output_type,
            "machine_inferred": suggestion.machine_inferred,
            "status": suggestion.status,
            "reviewed_by": suggestion.reviewed_by,
            "reviewed_at": _iso(suggestion.reviewed_at),
            "promoted": suggestion.status == "accepted",
            "cited_evidence_ids": list(suggestion.cited_evidence_ids),
            "label": "AI-generated / unverified / awaiting human review",
        }
        for suggestion in sorted(data.ai_suggestions, key=lambda s: s.suggestion_id)
    ]


def _audit(data: CaseData) -> dict[str, Any]:
    actions = [
        {
            "action": entry.action,
            "actor": entry.actor,
            "target": entry.target,
            "occurred_at": _iso(entry.occurred_at),
            "occurred_at_original_tz": entry.occurred_at_original_tz,
            "request_id": entry.request_id,
            "ip_address": entry.ip_address,
        }
        for entry in sorted(data.audit, key=lambda a: (a.occurred_at, a.action, a.target))
    ]
    return {"count": len(actions), "actions": actions}
