"""The data-egress guard (R9): de-identify a case into the ONLY thing allowed to cross the network.

This is the safety boundary. :func:`build_sanitized_summary` copies from the raw case ONLY safe,
structural facts — entity TYPES, roles (derived from type, never value), identity class, tier,
degree, counts, relationship/signal KINDS, and timing shape — and assigns each entity an opaque
token (``E1``, ``E2`` …). It NEVER copies a value (wallet address, IP, email, org name,
credential), an attribute (which may hold attacker-claimed PII / the darkweb ``description``
free-text), a timestamp, or any evidence content. By construction the outbound payload cannot
contain a sensitive field — the sanitizer builds the summary from a whitelist of safe fields, not
by redacting a copy of the raw data.

:func:`render_outbound_payload` serializes the sanitized summary to the exact text sent to the
model, so a test can assert sensitive strings never appear in it.
"""

from __future__ import annotations

import json

from .config import AgentConfig
from .models import (
    RawCaseView,
    SanitizedCorrelation,
    SanitizedEntity,
    SanitizedRelationship,
    SanitizedSummary,
)

# Coarse role derived from the entity TYPE only (never the value) — safe to send.
_ROLE_BY_TYPE: dict[str, str] = {
    "Wallet": "financial",
    "Transaction": "financial",
    "IP": "network-infrastructure",
    "Domain": "network-infrastructure",
    "URL": "network-infrastructure",
    "OnionAddress": "network-infrastructure",
    "FileHash": "file-or-content",
    "WebResource": "file-or-content",
    "EmailAddress": "contact",
    "EmailMessage": "contact",
    "PhoneNumber": "contact",
    "Account": "identity-or-handle",
    "Identity": "identity-or-handle",
    "Alias": "identity-or-handle",
    "AccessKey": "credential-or-access",
    "OAuthApp": "credential-or-access",
    "SessionToken": "credential-or-access",
    "LeakedCredential": "credential-or-access",
    "VictimOrg": "victim-organization",
    "ThreatActor": "threat-actor",
    "Campaign": "campaign",
    "MalwareFamily": "malware-family",
    "MitreTechnique": "technique",
    "CloudResource": "host-or-system",
    "Device": "host-or-system",
    "Process": "host-or-system",
    "Mutex": "host-or-system",
    "RegistryKey": "host-or-system",
}


def _role_for(entity_type: str) -> str:
    return _ROLE_BY_TYPE.get(entity_type, "other")


def build_sanitized_summary(
    raw: RawCaseView, config: AgentConfig
) -> tuple[SanitizedSummary, dict[str, str]]:
    """De-identify *raw* into the outbound summary + a SERVER-SIDE ``token -> node_key`` map.

    The returned map is NEVER sent anywhere; it lets a human reviewer resolve a token the model
    referenced back to a real node. The summary itself carries no value/attribute/timestamp.
    """
    ordered = sorted(raw.entities, key=lambda e: e.key)[: config.max_summary_entities]
    token_by_key = {entity.key: f"E{index + 1}" for index, entity in enumerate(ordered)}

    correlations_by_key: dict[str, int] = {}
    for corr in raw.correlations:
        for key in (corr.source_key, corr.target_key):
            correlations_by_key[key] = correlations_by_key.get(key, 0) + 1

    entities = tuple(
        SanitizedEntity(
            token=token_by_key[entity.key],
            entity_type=entity.entity_type,
            role=_role_for(entity.entity_type),
            identity_class=entity.identity_class,
            tier=entity.tier,
            degree=entity.degree,
            correlation_count=correlations_by_key.get(entity.key, 0),
            evidence_grounded=not entity.evidence_orphan,
        )
        for entity in ordered
    )

    # Relationships/correlations are emitted only between entities that made it into the summary
    # (so every token resolves), by TOKEN — never by value.
    relationships = tuple(
        SanitizedRelationship(
            source_token=token_by_key[edge.source_key],
            target_token=token_by_key[edge.target_key],
            rel_type=edge.rel_type,
            tier=edge.tier,
        )
        for edge in raw.edges
        if edge.source_key in token_by_key and edge.target_key in token_by_key
    )
    correlations = tuple(
        SanitizedCorrelation(
            source_token=token_by_key[corr.source_key],
            target_token=token_by_key[corr.target_key],
            signal_kinds=corr.signal_kinds,
            independent_signal_count=corr.independent_signal_count,
            single_signal=corr.single_signal,
            confidence=corr.confidence,
        )
        for corr in raw.correlations
        if corr.source_key in token_by_key and corr.target_key in token_by_key
    )

    entity_type_counts: dict[str, int] = {}
    for entity in raw.entities:
        entity_type_counts[entity.entity_type] = entity_type_counts.get(entity.entity_type, 0) + 1
    relationship_type_counts: dict[str, int] = {}
    for edge in raw.edges:
        relationship_type_counts[edge.rel_type] = relationship_type_counts.get(edge.rel_type, 0) + 1

    correlated_keys = {c.source_key for c in raw.correlations} | {
        c.target_key for c in raw.correlations
    }
    summary = SanitizedSummary(
        case_id=raw.case_id,
        entity_type_counts=entity_type_counts,
        relationship_type_counts=relationship_type_counts,
        entities=entities,
        relationships=relationships,
        correlations=correlations,
        timeline_event_count=raw.timeline.event_count,
        timeline_event_kind_counts=dict(raw.timeline.event_kind_counts),
        timeline_cooccurrence_counts=dict(raw.timeline.cooccurrence_counts),
        timeline_assumed_tz_count=raw.timeline.assumed_tz_count,
        entities_without_correlations=sum(1 for e in raw.entities if e.key not in correlated_keys),
        orphan_entity_count=sum(1 for e in raw.entities if e.evidence_orphan),
    )
    return summary, token_by_key


def render_outbound_payload(summary: SanitizedSummary) -> str:
    """Serialize the sanitized summary to the exact JSON text sent to the model (no raw values)."""
    body = {
        "case_id": summary.case_id,
        "entity_type_counts": summary.entity_type_counts,
        "relationship_type_counts": summary.relationship_type_counts,
        "entities": [
            {
                "token": e.token,
                "type": e.entity_type,
                "role": e.role,
                "identity_class": e.identity_class,
                "tier": e.tier,
                "degree": e.degree,
                "correlation_count": e.correlation_count,
                "evidence_grounded": e.evidence_grounded,
            }
            for e in summary.entities
        ],
        "relationships": [
            {"source": r.source_token, "target": r.target_token, "type": r.rel_type, "tier": r.tier}
            for r in summary.relationships
        ],
        "correlations": [
            {
                "source": c.source_token,
                "target": c.target_token,
                "signals": list(c.signal_kinds),
                "independent_signals": c.independent_signal_count,
                "single_signal": c.single_signal,
                "confidence": c.confidence,
            }
            for c in summary.correlations
        ],
        "timeline": {
            "event_count": summary.timeline_event_count,
            "event_kinds": summary.timeline_event_kind_counts,
            "cooccurrence_pairs": summary.timeline_cooccurrence_counts,
            "assumed_tz_events": summary.timeline_assumed_tz_count,
        },
        "gaps": {
            "entities_without_correlations": summary.entities_without_correlations,
            "orphan_entities": summary.orphan_entity_count,
        },
    }
    return json.dumps(body, sort_keys=True, indent=2)
