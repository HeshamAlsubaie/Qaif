"""The IOC ingestion module: a ForensicModule that extracts indicators from text.

``module_id = "ingestion.ioc"``, ``output_type = "confirmed"``. It reads the
verified copy handed to it as ``evidence.copy_path`` (never the original),
extracts indicators (defang-aware), and returns ``Entity`` objects — plus a
hashed exclusion :class:`Artifact` (written into the workdir) recording what it
chose to filter, and YARA ``Finding`` objects when a ruleset is configured.

Design commitments:

* **No normalization here.** Every ``Entity`` is built from a raw ``value``; the
  contract recomputes ``normalized_value``. Divergent normalization between
  modules is how one indicator becomes two graph nodes — so it lives in one place.
* **Confirmed output.** Extraction is a verifiable fact about the document, so no
  entity carries a confidence. Whether an indicator is *malicious* is a different
  question this module does not answer.
* **Provenance on every entity.** Each carries ``byte_offset``, ``byte_length``,
  ``line_number``, and the literal ``raw_match`` — an IOC you cannot locate in the
  source is one you cannot defend.
"""

from __future__ import annotations

import bisect
import hashlib
import json
import os
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from core.contracts import (
    Artifact,
    Entity,
    EntityType,
    Evidence,
    Finding,
    ModuleResult,
    OutputType,
    normalize_value,
    validate_result,
)

from .config import IocConfig
from .errors import YaraConfigurationError
from .exclusions import ExclusionRecord, classify_reserved_ip, match_allowlisted_domain
from .extract import Candidate, extract_candidates
from .yara_scan import YaraPythonScanner, YaraScanner

_MODULE_ID = "ingestion.ioc"
_MODULE_VERSION = "1.0.0"
_OUTPUT_TYPE: OutputType = "confirmed"
_EXCLUSION_ARTIFACT_NAME = "ingestion.ioc.exclusions.json"

# Content-type gate for supports(): the evidence_type values and filename
# extensions that name text-bearing evidence this module can extract from. A
# binary type (pcap, memory image, sample) matches neither and is not supported —
# the registry then routes it to a module that can read it, not here.
_TEXT_EVIDENCE_TYPES = frozenset(
    {
        "text",
        "txt",
        "plaintext",
        "log",
        "logs",
        "syslog",
        "report",
        "memo",
        "note",
        "email",
        "eml",
        "message",
        "mbox",
        "script",
        "source",
        "csv",
        "tsv",
        "json",
        "xml",
        "html",
        "htm",
        "markdown",
        "md",
        "config",
        "conf",
        "ini",
        "yaml",
        "yml",
    }
)
_TEXT_EXTENSIONS = frozenset(
    {
        "txt",
        "log",
        "csv",
        "tsv",
        "json",
        "xml",
        "html",
        "htm",
        "md",
        "eml",
        "mbox",
        "ini",
        "conf",
        "cfg",
        "yaml",
        "yml",
        "rtf",
        "text",
    }
)


class _OffsetMap:
    """Maps character offsets in the decoded text to byte offsets and line numbers.

    The text is decoded with ``surrogateescape`` so it round-trips to the exact
    source bytes; this map turns a character span into the byte offset and 1-based
    line number an investigator uses to find the indicator in the original file.
    """

    def __init__(self, text: str) -> None:
        byte_at = [0] * (len(text) + 1)
        acc = 0
        for index, char in enumerate(text):
            acc += len(char.encode("utf-8", "surrogateescape"))
            byte_at[index + 1] = acc
        self._byte_at = byte_at
        self._newlines = [index for index, char in enumerate(text) if char == "\n"]

    def byte_offset(self, char_index: int) -> int:
        return self._byte_at[char_index]

    def byte_length(self, start: int, end: int) -> int:
        return self._byte_at[end] - self._byte_at[start]

    def line_number(self, char_index: int) -> int:
        return bisect.bisect_left(self._newlines, char_index) + 1


class IocModule:
    """Extract confirmed IOC entities from text-bearing evidence (§4 ForensicModule)."""

    module_id: str = _MODULE_ID
    module_version: str = _MODULE_VERSION
    output_type: OutputType = _OUTPUT_TYPE

    def __init__(self, config: IocConfig | None = None, scanner: YaraScanner | None = None) -> None:
        self._config = config if config is not None else IocConfig()
        self._scanner = scanner if scanner is not None else YaraPythonScanner()

    def supports(self, evidence: Evidence) -> bool:
        """Return whether this module can analyze *evidence* — a real content gate.

        True only for text-bearing evidence, decided from ``evidence_type`` or the
        ``original_filename`` extension. Binary evidence (a PCAP, a memory image, a
        malware sample) matches neither and is not supported, so the registry can
        route it to a module that can actually read it rather than to this one.
        """
        if evidence.evidence_type.strip().lower() in _TEXT_EVIDENCE_TYPES:
            return True
        extension = Path(evidence.original_filename).suffix.lstrip(".").lower()
        return extension in _TEXT_EXTENSIONS

    def analyze(self, evidence: Evidence, workdir: Path) -> ModuleResult:
        """Extract indicators from the evidence's verified copy (never the original).

        Reads ``evidence.copy_path`` — the verified copy handed to the module by the
        contract — and writes derived output (the exclusion artifact) into
        *workdir*. Returns entities (with provenance), the hashed exclusion
        artifact, and YARA findings. Raises :class:`YaraConfigurationError` if a
        ruleset is configured but unreadable — scanning is never silently skipped.
        """
        copy_path = evidence.copy_path
        raw_bytes = copy_path.read_bytes()
        text = raw_bytes.decode("utf-8", "surrogateescape")
        offsets = _OffsetMap(text)
        observed_at = datetime.now(UTC)

        entities: list[Entity] = []
        exclusions: list[ExclusionRecord] = []
        for candidate in extract_candidates(text):
            rule = self._exclusion_rule(candidate)
            if rule is not None:
                exclusions.append(self._exclusion_record(candidate, rule, offsets))
            else:
                entities.append(self._entity(candidate, offsets, observed_at))

        findings = self._run_yara(evidence, copy_path, observed_at)
        artifact = self._write_exclusion_artifact(evidence, workdir, exclusions)

        result = ModuleResult(
            output_type=self.output_type, entities=entities, findings=findings, artifacts=[artifact]
        )
        # Self-check: a confirmed module must emit no confidence (R4). The core
        # runs this before persisting; running it here fails a regression at source.
        validate_result(self.output_type, result)
        return result

    # -- exclusion decisions ------------------------------------------------

    def _exclusion_rule(self, candidate: Candidate) -> str | None:
        """Return the exclusion rule label for *candidate*, or None to emit it."""
        if candidate.entity_type is EntityType.IP:
            return classify_reserved_ip(candidate.value)
        if candidate.entity_type is EntityType.DOMAIN:
            return self._allowlist_rule(candidate.value)
        if candidate.entity_type is EntityType.URL:
            return self._url_host_exclusion(candidate.value)
        return None

    def _allowlist_rule(self, domain_value: str) -> str | None:
        normalized = normalize_value(EntityType.DOMAIN, domain_value)
        entry = match_allowlisted_domain(normalized, self._config.benign_domain_allowlist)
        return f"benign-domain allowlist ({entry})" if entry is not None else None

    def _url_host_exclusion(self, url_value: str) -> str | None:
        """Exclude a URL whose host is itself excluded (benign or non-global)."""
        host = urlsplit(url_value).hostname
        if host is None:
            return None
        ip_rule = classify_reserved_ip(host)
        if ip_rule is not None:
            return ip_rule
        return self._allowlist_rule(host)

    # -- construction -------------------------------------------------------

    def _provenance(self, candidate: Candidate, offsets: _OffsetMap) -> dict[str, Any]:
        return {
            "byte_offset": offsets.byte_offset(candidate.start),
            "byte_length": offsets.byte_length(candidate.start, candidate.end),
            "line_number": offsets.line_number(candidate.start),
            "raw_match": candidate.raw_match,
            "defanged": candidate.defanged,
        }

    def _entity(self, candidate: Candidate, offsets: _OffsetMap, observed_at: datetime) -> Entity:
        attributes = {**candidate.attributes, **self._provenance(candidate, offsets)}
        # model_validate (not Entity(...)): normalized_value and the *_original_tz
        # companions are filled by the contract's before-validators, so they are
        # intentionally not passed here.
        return Entity.model_validate(
            {
                "entity_type": candidate.entity_type,
                "value": candidate.value,
                "first_seen": observed_at,
                "last_seen": observed_at,
                "source_module": self.module_id,
                "attributes": attributes,
            }
        )

    def _exclusion_record(
        self, candidate: Candidate, rule: str, offsets: _OffsetMap
    ) -> ExclusionRecord:
        return ExclusionRecord(
            value=candidate.value,
            entity_type=candidate.entity_type.value,
            rule=rule,
            raw_match=candidate.raw_match,
            byte_offset=offsets.byte_offset(candidate.start),
            byte_length=offsets.byte_length(candidate.start, candidate.end),
            line_number=offsets.line_number(candidate.start),
        )

    # -- YARA ---------------------------------------------------------------

    def _run_yara(
        self, evidence: Evidence, input_path: Path, observed_at: datetime
    ) -> list[Finding]:
        rules_path = self._config.yara_rules_path
        if rules_path is None:
            return []
        if not (rules_path.is_file() and os.access(rules_path, os.R_OK)):
            raise YaraConfigurationError(
                f"YARA ruleset {rules_path} is configured but not readable; refusing to "
                "report success without scanning"
            )
        findings: list[Finding] = []
        for match in self._scanner.scan(rules_path, input_path):
            # model_validate: timestamp_original_tz is filled by the before-validator.
            findings.append(
                Finding.model_validate(
                    {
                        "summary": (
                            f"YARA rule '{match.rule}' matched at byte offsets "
                            f"{list(match.offsets)}"
                        ),
                        "timestamp": observed_at,
                        "evidence_id": evidence.evidence_id,
                        "module_id": self.module_id,
                        "output_type": "confirmed",
                    }
                )
            )
        return findings

    # -- exclusion artifact -------------------------------------------------

    def _write_exclusion_artifact(
        self, evidence: Evidence, workdir: Path, exclusions: list[ExclusionRecord]
    ) -> Artifact:
        """Write the exclusion log as a hashed JSON artifact (requirement 3).

        Always written — an empty log is itself a forensic statement that nothing
        was filtered. The sha256 is computed over the exact bytes written.
        """
        payload = {
            "module_id": self.module_id,
            "module_version": self.module_version,
            "evidence_id": evidence.evidence_id,
            "evidence_sha256": evidence.sha256,
            "exclusions": [
                {
                    "value": record.value,
                    "entity_type": record.entity_type,
                    "rule": record.rule,
                    "raw_match": record.raw_match,
                    "byte_offset": record.byte_offset,
                    "byte_length": record.byte_length,
                    "line_number": record.line_number,
                }
                for record in exclusions
            ],
        }
        data = json.dumps(payload, indent=2, sort_keys=True).encode("utf-8")
        artifact_path = workdir / _EXCLUSION_ARTIFACT_NAME
        artifact_path.write_bytes(data)
        return Artifact(
            path=artifact_path,
            sha256=hashlib.sha256(data).hexdigest(),
            evidence_id=evidence.evidence_id,
        )


def build_module() -> IocModule:
    """Zero-argument factory for registry discovery (entry point ``qaif.modules``)."""
    return IocModule()
