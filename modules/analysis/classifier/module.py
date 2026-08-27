"""The malware-classification analysis module — ``analysis.classifier``, probabilistic.

Given a case reference naming a file hash (or a malware sample, whose ingest SHA-256 is
used), this module AGGREGATES what two named threat-intel sources already say about that
hash and reports it as canonical entities/relationships that join the single case graph:

* The file as a ``FileHash`` entity keyed by its hash (normalized via the shared contract's
  file-hash rule, so it correlates with the same file seen anywhere else).
* A ``MalwareFamily`` entity per DISTINCT family label the sources report — each carrying,
  as provenance, WHICH source assigned it (a MalwareBazaar signature or a VirusTotal vendor
  consensus) and on what basis. A family label with no source is impossible to emit.
* ``FileHash --CLASSIFIED_AS--> MalwareFamily`` per family.

**This module trains no model.** It looks a hash up in MalwareBazaar and VirusTotal and
reports what they already say — detection counts and the family labels they already assign.
It never predicts a family for a hash neither source knows; a hash unknown to a source is an
explicit finding, never a silent guess.

Everything is **probabilistic** (R4): every entity, relationship, and finding carries a
confidence, and each finding lands in the probabilistic tier with a non-empty
``method_description`` and ``limitations``. Confidence is derived from SOURCE AGREEMENT —
both sources name the same family (higher), one source names it (lower), or the sources
name *different* families (both recorded, disagreement stated, never silently resolved).
Vendor family naming is not standardized across vendors (e.g. ``Emotet`` vs ``Geodo``); the
module reports what each source literally said and records that non-standardization as a
limitation rather than canonicalizing aliases with an indefensible hardcoded map.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path

from core.contracts import (
    Entity,
    EntityType,
    Evidence,
    Finding,
    ModuleError,
    ModuleResult,
    OutputType,
    Relationship,
    RelationshipType,
    normalize_value,
    validate_result,
)
from modules.analysis.crypto.cache import RateLimiter, ResponseCache
from modules.analysis.crypto.errors import DataSourceError
from modules.analysis.crypto.http import JsonHttpClient

from .config import ClassifierConfig
from .errors import ClassifierReferenceError
from .ipv4 import ipv4_opener
from .sources import (
    CachingReputationSource,
    MalwareBazaarSource,
    ReputationSource,
    SourceFamily,
    SourceReport,
    VirusTotalSource,
)

_MODULE_ID = "analysis.classifier"
_MODULE_VERSION = "1.0.0"
_OUTPUT_TYPE: OutputType = "probabilistic"

# Evidence/reference types this module accepts: a bare/JSON file-hash reference, or a sample
# whose ingest SHA-256 (R2) is looked up WITHOUT opening the sample (R1 — the binary is never
# parsed; only its already-computed hash is used).
_HASH_TYPES = frozenset(
    {
        "file-hash",
        "filehash",
        "file_hash",
        "hash",
        "hash-reference",
        "hash-ref",
        "malware-hash",
        "sha256",
        "sha1",
        "md5",
        "ioc-hash",
    }
)
_SAMPLE_TYPES = frozenset(
    {
        "sample",
        "malware-sample",
        "malware",
        "file",
        "binary",
        "executable",
        "pe",
        "dropper",
    }
)
_SUPPORTED_TYPES = _HASH_TYPES | _SAMPLE_TYPES

_HEX_DIGITS = frozenset("0123456789abcdefABCDEF")
# Valid file-hash hex lengths -> algorithm label (MD5/SHA-1/SHA-256; MalwareBazaar and VT
# all accept these). A value of any other length is not a usable hash.
_HASH_ALGORITHMS = {32: "md5", 40: "sha1", 64: "sha256"}

_SOURCE_MALWAREBAZAAR = "MalwareBazaar"
_SOURCE_VIRUSTOTAL = "VirusTotal"

# The single limitations statement carried by every finding (R4). Disagreement-specific
# findings additionally append the concrete disagreement so an omission is never inferred away.
_LIMITATIONS = (
    "This is a probabilistic reputation aggregation across third-party threat-intel sources, "
    "not confirmed evidence. This module trains NO model and predicts NO family: every family "
    "label is a label a NAMED source (MalwareBazaar or VirusTotal) already assigned, reported "
    "verbatim. Vendor family naming is NOT standardized across vendors (e.g. 'Emotet' vs "
    "'Geodo'); aliases are deliberately not canonicalized here, so two sources may name the "
    "same thing differently or the same name differently. A hash being unknown to a source is "
    "an absence of a record, NOT proof the file is benign. Detection counts are vendor "
    "opinions, not ground truth. Confidence reflects only whether the two sources agree."
)


@dataclass(frozen=True)
class ClassifyRequest:
    """A parsed case reference: which file hash to look up, and by which algorithm."""

    file_hash: str
    algorithm: str


@dataclass
class _FamilyGroup:
    """All labels for one family (grouped by normalized name), with the sources that named it."""

    literal: str
    labels: list[SourceFamily] = field(default_factory=list)
    sources: set[str] = field(default_factory=set)


class ClassifierModule:
    """Malware classification by reputation/family-label aggregation — probabilistic (§4)."""

    module_id: str = _MODULE_ID
    module_version: str = _MODULE_VERSION
    output_type: OutputType = _OUTPUT_TYPE

    def __init__(
        self,
        config: ClassifierConfig,
        *,
        malwarebazaar_source: ReputationSource | None = None,
        virustotal_source: ReputationSource | None = None,
    ) -> None:
        self._config = config
        # Injected sources are used verbatim (unit tests). Real backends are built lazily and
        # wrapped in a cache so a re-run makes zero network calls.
        self._mb_source = malwarebazaar_source
        self._vt_source = virustotal_source

    def supports(self, evidence: Evidence) -> bool:
        """Gate on a file-hash reference or a sample evidence type."""
        return evidence.evidence_type.strip().lower() in _SUPPORTED_TYPES

    def analyze(self, evidence: Evidence, workdir: Path) -> ModuleResult:
        """Look the file hash up in both sources and emit the classification subgraph.

        Resolves the hash from the case reference (a hash-type evidence reads
        ``evidence.copy_path``; a sample-type evidence uses the ingest SHA-256 WITHOUT
        opening the binary — R1/R2), consults MalwareBazaar and VirusTotal (each cached),
        and returns probabilistic entities, CLASSIFIED_AS relationships, and findings.
        Emits no artifacts. A source failure is surfaced as a ModuleError plus a finding,
        never swallowed; it does not lose the other source's result.
        """
        request = self._parse_reference(evidence)
        mb_report, mb_error = self._consult(self._malwarebazaar(), request.file_hash)
        vt_report, vt_error = self._consult(self._virustotal(), request.file_hash)

        result = self._to_module_result(request, evidence, mb_report, mb_error, vt_report, vt_error)
        validate_result(self.output_type, result)  # probabilistic => confidence required (R4)
        return result

    # -- reference parsing ---------------------------------------------------

    def _parse_reference(self, evidence: Evidence) -> ClassifyRequest:
        """Resolve the file hash to look up from the evidence.

        For a *sample* evidence type, the ingest SHA-256 (already computed and re-verified,
        R2) is used directly — the sample binary is never opened (R1). For a *hash* evidence
        type, the reference file (a small JSON object ``{"hash": "..."}`` or a bare hash) is
        read from the verified copy. Either way the value must be a valid MD5/SHA-1/SHA-256.
        """
        evidence_type = evidence.evidence_type.strip().lower()
        if evidence_type in _SAMPLE_TYPES:
            return self._build_request(evidence.sha256, source="the sample's ingest SHA-256")
        raw = self._read_reference(evidence)
        return self._build_request(raw, source="the hash reference")

    def _read_reference(self, evidence: Evidence) -> str:
        path = evidence.copy_path
        if not path.is_file():
            raise ClassifierReferenceError(
                "classifier reference file is missing; expected a file hash"
            )
        text = path.read_text(encoding="utf-8", errors="replace").strip()
        if not text:
            raise ClassifierReferenceError("classifier reference is empty; expected a file hash")
        try:
            payload = json.loads(text)
        except json.JSONDecodeError:
            return text.split()[0]
        if isinstance(payload, dict):
            for key in ("hash", "sha256", "sha1", "md5"):
                value = payload.get(key)
                if isinstance(value, str) and value.strip():
                    return value.strip()
            raise ClassifierReferenceError("classifier reference JSON names no hash")
        if isinstance(payload, str) and payload.strip():
            return payload.strip()
        return text.split()[0]

    def _build_request(self, value: str, *, source: str) -> ClassifyRequest:
        candidate = value.strip()
        algorithm = _HASH_ALGORITHMS.get(len(candidate))
        if algorithm is None or not all(ch in _HEX_DIGITS for ch in candidate):
            raise ClassifierReferenceError(
                f"{source} {candidate!r} is not a valid MD5/SHA-1/SHA-256 hash "
                f"(expected 32, 40, or 64 hex characters)"
            )
        return ClassifyRequest(
            file_hash=normalize_value(EntityType.FILE_HASH, candidate), algorithm=algorithm
        )

    # -- source wiring -------------------------------------------------------

    def _consult(
        self, source: ReputationSource, file_hash: str
    ) -> tuple[SourceReport | None, str | None]:
        """Look *file_hash* up, returning ``(report, None)`` or ``(None, error_message)``.

        A :class:`DataSourceError` (throttle, transport, or a non-``ok`` source status) is
        caught and returned as a message so the module can surface it as a ModuleError plus a
        finding — a source that could not be consulted is visible, never silently dropped,
        and never loses the other source's result. Only that declared failure type is caught.
        """
        try:
            return source.lookup(file_hash), None
        except DataSourceError as exc:
            return None, str(exc)

    def _malwarebazaar(self) -> ReputationSource:
        if self._mb_source is not None:
            return self._mb_source
        return self._build_malwarebazaar()

    def _virustotal(self) -> ReputationSource:
        if self._vt_source is not None:
            return self._vt_source
        return self._build_virustotal()

    def _build_malwarebazaar(self) -> ReputationSource:  # pragma: no cover - real backend
        http = JsonHttpClient(
            self._config.timeout_seconds,
            RateLimiter(self._config.malwarebazaar_min_interval_seconds),
            max_retries=self._config.max_retries,
            # Pin IPv4: mb-api.abuse.ch's IPv6 endpoint hangs on some networks (§14).
            opener=ipv4_opener(),
        )
        backend = MalwareBazaarSource(
            self._config.malwarebazaar_url, http, self._config.malwarebazaar_api_key
        )
        return CachingReputationSource(backend, self._cache())

    def _build_virustotal(self) -> ReputationSource:  # pragma: no cover - real backend
        http = JsonHttpClient(
            self._config.timeout_seconds,
            RateLimiter(self._config.virustotal_rate_interval()),  # <= 4 calls/minute
            max_retries=self._config.max_retries,
            # Pin IPv4: www.virustotal.com's IPv6 endpoint hangs on some networks (§14).
            opener=ipv4_opener(),
        )
        backend = VirusTotalSource(
            self._config.virustotal_url, http, self._config.virustotal_api_key
        )
        return CachingReputationSource(backend, self._cache())

    def _cache(self) -> ResponseCache:  # pragma: no cover - real backend construction
        directory = self._config.cache_dir or (Path.home() / ".cache" / "qaif-classifier")
        return ResponseCache(directory, self._config.cache_ttl_seconds)

    # -- mapping to the case graph -------------------------------------------

    def _to_module_result(
        self,
        request: ClassifyRequest,
        evidence: Evidence,
        mb_report: SourceReport | None,
        mb_error: str | None,
        vt_report: SourceReport | None,
        vt_error: str | None,
    ) -> ModuleResult:
        now = datetime.now(UTC)
        present = [r for r in (mb_report, vt_report) if r is not None and r.present]

        groups = self._group_families(present)
        overlap = self._overlapping_families(mb_report, vt_report)
        disagreement = self._is_disagreement(mb_report, vt_report, overlap)

        file_entity = self._file_entity(request, present, now)
        entities: list[Entity] = [file_entity]
        relationships: list[Relationship] = []
        for group in groups.values():
            family_entity = self._family_entity(group, disagreement, now)
            entities.append(family_entity)
            relationships.append(self._classified_as(file_entity, family_entity, evidence, now))

        findings = self._build_findings(
            request, evidence, mb_report, mb_error, vt_report, vt_error, overlap, disagreement, now
        )
        errors = self._build_errors(evidence, mb_error, vt_error)
        # No artifacts: the classification derives no stored files; provenance lives on the
        # entities (source labels/bases) and in the findings.
        return ModuleResult(
            output_type=self.output_type,
            entities=entities,
            relationships=relationships,
            findings=findings,
            errors=errors,
        )

    def _group_families(self, present: list[SourceReport]) -> dict[str, _FamilyGroup]:
        """Group every reported family by its NORMALIZED name, preserving each literal label.

        Grouping is by the shared contract's malware-family normalization (case-fold only —
        aliases are NOT resolved). The first literal label seen names the entity; every
        source's literal label and basis are retained so the entity's provenance shows WHICH
        source assigned it and how.
        """
        groups: dict[str, _FamilyGroup] = {}
        for report in present:
            for family in report.families:
                key = normalize_value(EntityType.MALWARE_FAMILY, family.name)
                group = groups.get(key)
                if group is None:
                    group = _FamilyGroup(literal=family.name)
                    groups[key] = group
                group.labels.append(family)
                group.sources.add(family.source)
        return groups

    @staticmethod
    def _family_names(report: SourceReport | None) -> set[str]:
        if report is None or not report.present:
            return set()
        return {normalize_value(EntityType.MALWARE_FAMILY, f.name) for f in report.families}

    def _overlapping_families(
        self, mb_report: SourceReport | None, vt_report: SourceReport | None
    ) -> set[str]:
        """Normalized family names BOTH sources named (the agreement set)."""
        return self._family_names(mb_report) & self._family_names(vt_report)

    def _is_disagreement(
        self,
        mb_report: SourceReport | None,
        vt_report: SourceReport | None,
        overlap: set[str],
    ) -> bool:
        """True iff both sources named at least one family but share NONE — a real disagreement."""
        mb_named = bool(self._family_names(mb_report))
        vt_named = bool(self._family_names(vt_report))
        return mb_named and vt_named and not overlap

    def _confidence_for(self, group: _FamilyGroup, disagreement: bool) -> float:
        if len(group.sources) >= 2:
            return self._config.agreement_confidence
        if disagreement:
            return self._config.disagreement_confidence
        return self._config.single_source_confidence

    @staticmethod
    def _agreement_label(group: _FamilyGroup, disagreement: bool) -> str:
        if len(group.sources) >= 2:
            return "both-sources"
        return "disagreement" if disagreement else "single-source"

    # -- entities ------------------------------------------------------------

    def _file_entity(
        self, request: ClassifyRequest, present: list[SourceReport], now: datetime
    ) -> Entity:
        attributes: dict[str, object] = {
            "queried_hash": request.file_hash,
            "hash_algorithm": request.algorithm,
            "present_in": [r.source for r in present],
        }
        for report in present:
            if report.source == _SOURCE_VIRUSTOTAL and report.detections:
                attributes["virustotal_detections"] = dict(report.detections)
            if report.source == _SOURCE_MALWAREBAZAAR and report.metadata:
                attributes["malwarebazaar"] = dict(report.metadata)
        return Entity.model_validate(
            {
                "entity_type": EntityType.FILE_HASH,
                "value": request.file_hash,
                "first_seen": now,
                "last_seen": now,
                "source_module": self.module_id,
                # The hash IDENTITY is certain; what is probabilistic is the family
                # attribution below. file_confidence defaults to 1.0 for that reason.
                "confidence": self._config.file_confidence,
                "attributes": attributes,
            }
        )

    def _family_entity(self, group: _FamilyGroup, disagreement: bool, now: datetime) -> Entity:
        return Entity.model_validate(
            {
                "entity_type": EntityType.MALWARE_FAMILY,
                "value": group.literal,
                "first_seen": now,
                "last_seen": now,
                "source_module": self.module_id,
                "confidence": self._confidence_for(group, disagreement),
                "attributes": {
                    # Provenance: a family label NEVER exists here without a named source.
                    "assigned_by": sorted(group.sources),
                    "source_labels": [
                        {"source": f.source, "label": f.name, "basis": f.basis}
                        for f in group.labels
                    ],
                    "agreement": self._agreement_label(group, disagreement),
                },
            }
        )

    def _classified_as(
        self, file_entity: Entity, family_entity: Entity, evidence: Evidence, now: datetime
    ) -> Relationship:
        return Relationship.model_validate(
            {
                "source": file_entity,
                "target": family_entity,
                "relationship_type": RelationshipType.CLASSIFIED_AS,
                "timestamp": now,
                "source_module": self.module_id,
                # No transaction/hash underlies the label; the provenance is the third-party
                # lookup performed on THIS case evidence (the sources are named on the entity).
                "evidence_id": evidence.evidence_id,
                "confidence": family_entity.confidence,
            }
        )

    # -- findings & errors ---------------------------------------------------

    def _build_findings(
        self,
        request: ClassifyRequest,
        evidence: Evidence,
        mb_report: SourceReport | None,
        mb_error: str | None,
        vt_report: SourceReport | None,
        vt_error: str | None,
        overlap: set[str],
        disagreement: bool,
        now: datetime,
    ) -> list[Finding]:
        findings: list[Finding] = [
            self._summary_finding(request, mb_report, vt_report, now, evidence)
        ]
        findings.append(self._malwarebazaar_finding(request, mb_report, mb_error, now, evidence))
        findings.append(self._virustotal_finding(request, vt_report, vt_error, now, evidence))
        if overlap:
            findings.append(self._agreement_finding(request, overlap, now, evidence))
        if disagreement:
            findings.append(
                self._disagreement_finding(request, mb_report, vt_report, now, evidence)
            )
        return findings

    def _summary_finding(
        self,
        request: ClassifyRequest,
        mb_report: SourceReport | None,
        vt_report: SourceReport | None,
        now: datetime,
        evidence: Evidence,
    ) -> Finding:
        present_sources = [r.source for r in (mb_report, vt_report) if r is not None and r.present]
        family_count = len(
            self._group_families([r for r in (mb_report, vt_report) if r and r.present])
        )
        where = ", ".join(present_sources) if present_sources else "neither source"
        return self._finding(
            summary=(
                f"Classified {request.algorithm.upper()} {request.file_hash} by reputation "
                f"aggregation across MalwareBazaar and VirusTotal: known to {where}; "
                f"{family_count} distinct family label(s) reported. This is a probabilistic "
                f"reputation aggregation — an indicator, not confirmed evidence, and not a "
                f"model prediction: every label traces to a named source."
            ),
            evidence=evidence,
            when=now,
            confidence=self._config.agreement_confidence,
            method=(
                "Looked the hash up in two named threat-intel sources and reported what they "
                "already say: MalwareBazaar get_info (signature label + metadata) and VirusTotal "
                "GET /files/<hash> (last_analysis_stats + popular_threat_classification). No model "
                "is built or run; no family is predicted for an unknown sample."
            ),
        )

    def _malwarebazaar_finding(
        self,
        request: ClassifyRequest,
        report: SourceReport | None,
        error: str | None,
        now: datetime,
        evidence: Evidence,
    ) -> Finding:
        if error is not None:
            summary = (
                f"MalwareBazaar could NOT be consulted for {request.file_hash}: {error}. This "
                f"source's opinion is unavailable — its absence here is not evidence either way."
            )
        elif report is not None and report.present:
            labels = ", ".join(f.name for f in report.families) or "no family signature"
            summary = (
                f"{request.file_hash} IS present in the MalwareBazaar corpus "
                f"(query_status=ok); signature: {labels}."
            )
        else:
            status = report.status if report is not None else "hash_not_found"
            summary = (
                f"{request.file_hash} is NOT present in the MalwareBazaar corpus "
                f"(query_status={status}). This is a record of absence, not proof the file is "
                f"benign."
            )
        return self._finding(
            summary=summary,
            evidence=evidence,
            when=now,
            confidence=self._config.single_source_confidence,
            method=(
                "abuse.ch MalwareBazaar get_info (POST query=get_info&hash=...). The result is "
                "the query_status body field, not the HTTP status: 'ok' is a hit, "
                "'hash_not_found' is a corpus miss (recorded, never silent), any other status "
                "is surfaced as an error. Lookup-only; the sample is never downloaded."
            ),
        )

    def _virustotal_finding(
        self,
        request: ClassifyRequest,
        report: SourceReport | None,
        error: str | None,
        now: datetime,
        evidence: Evidence,
    ) -> Finding:
        if error is not None:
            summary = (
                f"VirusTotal could NOT be consulted for {request.file_hash}: {error}. This "
                f"source's opinion is unavailable — its absence here is not evidence either way."
            )
        elif report is not None and report.present:
            stats = report.detections or {}
            malicious = stats.get("malicious", 0)
            suspicious = stats.get("suspicious", 0)
            labels = ", ".join(f.name for f in report.families) or "no consensus family name"
            summary = (
                f"{request.file_hash} IS present in VirusTotal: {malicious} engine(s) flagged it "
                f"malicious, {suspicious} suspicious; vendor family consensus: {labels}."
            )
        else:
            summary = (
                f"{request.file_hash} is NOT present in VirusTotal (HTTP 404). This is a record "
                f"of absence, not proof the file is benign."
            )
        return self._finding(
            summary=summary,
            evidence=evidence,
            when=now,
            confidence=self._config.single_source_confidence,
            method=(
                "VirusTotal GET /files/<hash> (x-apikey header). last_analysis_stats gives the "
                "detection counts and popular_threat_classification gives the vendor family "
                "consensus; a 404 is a 'not present' finding, never an error. Lookup-only; no "
                "sample is uploaded (R9)."
            ),
        )

    def _agreement_finding(
        self, request: ClassifyRequest, overlap: set[str], now: datetime, evidence: Evidence
    ) -> Finding:
        families = ", ".join(sorted(overlap))
        return self._finding(
            summary=(
                f"MalwareBazaar and VirusTotal AGREE on family label(s) [{families}] for "
                f"{request.file_hash}: both sources independently assign the same family, so this "
                f"classification is scored at higher confidence. Still an indicator, not "
                f"confirmed evidence."
            ),
            evidence=evidence,
            when=now,
            confidence=self._config.agreement_confidence,
            method=(
                "Case-folded set intersection of the family labels the two sources literally "
                "reported (aliases are not canonicalized); a non-empty intersection is agreement."
            ),
        )

    def _disagreement_finding(
        self,
        request: ClassifyRequest,
        mb_report: SourceReport | None,
        vt_report: SourceReport | None,
        now: datetime,
        evidence: Evidence,
    ) -> Finding:
        mb_labels = ", ".join(f.name for f in mb_report.families) if mb_report else ""
        vt_labels = ", ".join(f.name for f in vt_report.families) if vt_report else ""
        disagreement_note = (
            f" Disagreement: MalwareBazaar assigned [{mb_labels}] while VirusTotal assigned "
            f"[{vt_labels}]; BOTH families are recorded above and neither is silently chosen. "
            f"Family naming is not standardized across vendors, so this may be a naming "
            f"difference rather than a substantive one."
        )
        return self._finding(
            summary=(
                f"MalwareBazaar and VirusTotal DISAGREE on the family of {request.file_hash}: "
                f"they name different families and share none. Both are emitted as separate "
                f"MalwareFamily entities at reduced confidence; the tool does not pick a winner."
            ),
            evidence=evidence,
            when=now,
            confidence=self._config.disagreement_confidence,
            method=(
                "The two sources' family-label sets were compared case-insensitively and found "
                "to have an empty intersection while both were non-empty."
            ),
            limitations=_LIMITATIONS + disagreement_note,
        )

    def _build_errors(
        self, evidence: Evidence, mb_error: str | None, vt_error: str | None
    ) -> list[ModuleError]:
        errors: list[ModuleError] = []
        if mb_error is not None:
            errors.append(
                ModuleError(
                    message=f"MalwareBazaar lookup failed: {mb_error}",
                    module_id=self.module_id,
                    evidence_id=evidence.evidence_id,
                )
            )
        if vt_error is not None:
            errors.append(
                ModuleError(
                    message=f"VirusTotal lookup failed: {vt_error}",
                    module_id=self.module_id,
                    evidence_id=evidence.evidence_id,
                )
            )
        return errors

    def _finding(
        self,
        *,
        summary: str,
        evidence: Evidence,
        when: datetime,
        confidence: float,
        method: str,
        limitations: str = _LIMITATIONS,
    ) -> Finding:
        return Finding.model_validate(
            {
                "summary": summary,
                "timestamp": when,
                "evidence_id": evidence.evidence_id,
                "module_id": self.module_id,
                "output_type": "probabilistic",
                "confidence": confidence,
                "method_description": method,
                "limitations": limitations,
            }
        )


def build_module() -> ClassifierModule:
    """Zero-argument factory for registry discovery (entry point ``qaif.modules``)."""
    return ClassifierModule(ClassifierConfig.from_env())
