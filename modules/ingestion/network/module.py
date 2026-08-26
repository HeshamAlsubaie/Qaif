"""The network ingestion module: a ForensicModule wrapping Zeek + Suricata.

``module_id = "ingestion.network"``, ``output_type = "confirmed"``. It runs Zeek
and Suricata (as pinned containers, via an injectable runner) over the verified
copy of a PCAP, maps Zeek's logs to entities and relationships, turns Suricata
alerts into findings, and registers every generated log as a hashed, reproducible
Artifact.

Design commitments:

* **Operate only on ``evidence.copy_path``** (R1) — never the original.
* **No normalization here** — entity construction delegates to ``core.contracts``
  exactly as ``ingestion.ioc`` does.
* **Confirmed output** — extraction and alert-matching are verifiable facts about
  the capture, so no entity/relationship carries a confidence. A Suricata alert is
  a confirmed *ruleset match*, not a claim the traffic was malicious; the Finding
  text keeps that distinction.
* **Fail loudly** — an unavailable image, a missing/unreadable ruleset, a non-zero
  tool exit, or a missing required log all raise. A partial parse reported as
  success is a forensic defect.
"""

from __future__ import annotations

import hashlib
import ipaddress
import os
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from core.contracts import (
    Artifact,
    Entity,
    EntityType,
    Evidence,
    Finding,
    ModuleResult,
    OutputType,
    Relationship,
    RelationshipType,
    normalize_value,
    validate_result,
)

from . import suricata, zeek
from .config import NetworkConfig, ToolRun
from .errors import MissingLogError, RulesetError, ToolExecutionError
from .runner import ContainerRunner, DockerContainerRunner

_MODULE_ID = "ingestion.network"
_MODULE_VERSION = "1.0.0"
_OUTPUT_TYPE: OutputType = "confirmed"

# Evidence types / extensions this module handles.
_PCAP_TYPES = frozenset({"pcap", "pcapng", "cap"})
_PCAP_EXTENSIONS = frozenset({"pcap", "pcapng", "cap"})

# The Zeek logs the module maps, in artifact order.
_ZEEK_LOGS = ("conn.log", "dns.log", "http.log", "ssl.log", "files.log")
_EVE_JSON = "eve.json"

# (message, percent) sink for long-running progress; Celery wires update_state.
ProgressReporter = Callable[[str, int], None]


def _noop_progress(_message: str, _percent: int) -> None:
    return None


def _epoch_utc(ts: float) -> datetime:
    """Zeek epoch float -> UTC-aware datetime (R8: an epoch instant is UTC)."""
    return datetime.fromtimestamp(ts, tz=UTC)


def _iso_utc(value: str) -> datetime:
    """Suricata ISO-8601 timestamp -> UTC-aware datetime, keeping the instant.

    Python 3.12's ``fromisoformat`` parses Suricata's form (basic-format ``+0000``
    offset and ``Z`` included); a value it cannot parse raises, failing loudly
    rather than being silently coerced. A naive value is treated as UTC.
    """
    parsed = datetime.fromisoformat(value)
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=UTC)
    return parsed.astimezone(UTC)


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return False
    return True


@dataclass
class _EntityObs:
    entity_type: EntityType
    value: str
    first_seen: datetime
    last_seen: datetime
    attributes: dict[str, Any]


_Key = tuple[str, str]


@dataclass
class _GraphBuilder:
    """Accumulates entity observations (deduped) and relationship events."""

    module_id: str
    evidence_id: str
    _obs: dict[_Key, _EntityObs] = field(default_factory=dict)
    _order: list[_Key] = field(default_factory=list)
    _rels: list[tuple[RelationshipType, _Key, _Key, datetime]] = field(default_factory=list)

    def entity(
        self, entity_type: EntityType, value: str, when: datetime, **attributes: str
    ) -> _Key:
        """Record one observation of an entity, merging first/last seen on repeat."""
        key = (entity_type.value, normalize_value(entity_type, value))
        existing = self._obs.get(key)
        if existing is None:
            self._obs[key] = _EntityObs(entity_type, value, when, when, dict(attributes))
            self._order.append(key)
        else:
            existing.first_seen = min(existing.first_seen, when)
            existing.last_seen = max(existing.last_seen, when)
        return key

    def relate(
        self, rel_type: RelationshipType, source: _Key, target: _Key, when: datetime
    ) -> None:
        self._rels.append((rel_type, source, target, when))

    def build(self) -> tuple[list[Entity], list[Relationship]]:
        entities: list[Entity] = []
        by_key: dict[_Key, Entity] = {}
        for key in self._order:
            obs = self._obs[key]
            entity = Entity.model_validate(
                {
                    "entity_type": obs.entity_type,
                    "value": obs.value,
                    "first_seen": obs.first_seen,
                    "last_seen": obs.last_seen,
                    "source_module": self.module_id,
                    "attributes": obs.attributes,
                }
            )
            by_key[key] = entity
            entities.append(entity)
        relationships = [
            Relationship.model_validate(
                {
                    "source": by_key[source],
                    "target": by_key[target],
                    "relationship_type": rel_type,
                    "timestamp": when,
                    "source_module": self.module_id,
                    "evidence_id": self.evidence_id,
                }
            )
            for rel_type, source, target, when in self._rels
        ]
        return entities, relationships


class NetworkModule:
    """Extract confirmed network entities/relationships/findings from a PCAP (§4)."""

    module_id: str = _MODULE_ID
    module_version: str = _MODULE_VERSION
    output_type: OutputType = _OUTPUT_TYPE

    def __init__(self, config: NetworkConfig, runner: ContainerRunner | None = None) -> None:
        self._config = config
        self._runner = runner if runner is not None else DockerContainerRunner(config)

    def supports(self, evidence: Evidence) -> bool:
        """True only for pcap/pcapng evidence (by type or filename extension)."""
        if evidence.evidence_type.strip().lower() in _PCAP_TYPES:
            return True
        extension = Path(evidence.original_filename).suffix.lstrip(".").lower()
        return extension in _PCAP_EXTENSIONS

    def analyze(
        self,
        evidence: Evidence,
        workdir: Path,
        progress: ProgressReporter | None = None,
    ) -> ModuleResult:
        """Run Zeek + Suricata on the verified copy and assemble the result.

        Raises on any degradation (see module docstring). ``progress`` receives
        ``(message, percent)`` updates so a Celery task can report long-running
        state; it defaults to a no-op for synchronous callers.
        """
        report = progress if progress is not None else _noop_progress
        copy_path = evidence.copy_path

        report("validating configuration", 5)
        ruleset = self._require_ruleset()

        report("running Zeek", 15)
        zeek_out = workdir / "zeek"
        zeek_run = self._runner.run_zeek(copy_path, zeek_out)
        self._require_exit_ok(zeek_run, "zeek")
        self._require_logs(zeek_out, self._config.required_zeek_logs)

        report("running Suricata", 45)
        suri_out = workdir / "suricata"
        suri_run = self._runner.run_suricata(copy_path, ruleset, suri_out)
        self._require_exit_ok(suri_run, "suricata")
        self._require_logs(suri_out, (_EVE_JSON,))

        report("parsing logs", 70)
        builder = _GraphBuilder(self.module_id, evidence.evidence_id)
        self._map_zeek(zeek_out, builder)
        findings = self._map_suricata(suri_out / _EVE_JSON, evidence.evidence_id)

        report("building graph", 85)
        entities, relationships = builder.build()

        report("hashing artifacts", 95)
        artifacts = self._collect_artifacts(evidence, zeek_out, zeek_run, suri_out, suri_run)

        result = ModuleResult(
            output_type=self.output_type,
            entities=entities,
            relationships=relationships,
            findings=findings,
            artifacts=artifacts,
        )
        validate_result(self.output_type, result)  # confirmed => no confidence (R4)
        report("complete", 100)
        return result

    # -- guards -------------------------------------------------------------

    def _require_ruleset(self) -> Path:
        ruleset = self._config.suricata_ruleset_path
        if ruleset is None:
            raise RulesetError("no Suricata ruleset configured; refusing to run without one")
        if not (ruleset.is_file() and os.access(ruleset, os.R_OK)):
            raise RulesetError(f"Suricata ruleset {ruleset} is missing or unreadable")
        return ruleset

    def _require_exit_ok(self, run: ToolRun, tool: str) -> None:
        if run.returncode != 0:
            raise ToolExecutionError(
                f"{tool} exited {run.returncode}; refusing to parse partial logs. "
                f"stderr:\n{run.stderr.strip()}"
            )

    def _require_logs(self, out_dir: Path, required: tuple[str, ...]) -> None:
        for name in required:
            if not (out_dir / name).is_file():
                raise MissingLogError(
                    f"expected log {name!r} was not produced in {out_dir}; refusing to emit a "
                    "partial entity set (a missing log must not read as 'no such traffic')"
                )

    # -- Zeek mapping -------------------------------------------------------

    def _map_zeek(self, zeek_out: Path, builder: _GraphBuilder) -> None:
        conn = zeek_out / "conn.log"
        if conn.is_file():
            for conn_rec in zeek.parse_conn_log(conn):
                when = _epoch_utc(conn_rec.ts)
                orig = builder.entity(EntityType.IP, conn_rec.orig_h, when, source_log="conn.log")
                resp = builder.entity(EntityType.IP, conn_rec.resp_h, when, source_log="conn.log")
                builder.relate(RelationshipType.CONNECTED_TO, orig, resp, when)

        dns = zeek_out / "dns.log"
        if dns.is_file():
            for dns_rec in zeek.parse_dns_log(dns):
                when = _epoch_utc(dns_rec.ts)
                query = builder.entity(EntityType.DOMAIN, dns_rec.query, when, source_log="dns.log")
                for answer in dns_rec.answers:
                    if _is_ip(answer):
                        addr = builder.entity(EntityType.IP, answer, when, source_log="dns.log")
                        builder.relate(RelationshipType.RESOLVED_TO, query, addr, when)

        http = zeek_out / "http.log"
        if http.is_file():
            for http_rec in zeek.parse_http_log(http):
                when = _epoch_utc(http_rec.ts)
                url = f"http://{http_rec.host}{http_rec.uri}"
                builder.entity(EntityType.URL, url, when, source_log="http.log")
                host_type = EntityType.IP if _is_ip(http_rec.host) else EntityType.DOMAIN
                builder.entity(host_type, http_rec.host, when, source_log="http.log")

        ssl = zeek_out / "ssl.log"
        if ssl.is_file():
            for ssl_rec in zeek.parse_ssl_log(ssl):
                when = _epoch_utc(ssl_rec.ts)
                builder.entity(EntityType.DOMAIN, ssl_rec.server_name, when, source_log="ssl.log")

        files = zeek_out / "files.log"
        if files.is_file():
            for file_rec in zeek.parse_files_log(files):
                when = _epoch_utc(file_rec.ts)
                value, hash_type = _best_hash(file_rec)
                if value is not None and hash_type is not None:
                    builder.entity(
                        EntityType.FILE_HASH,
                        value,
                        when,
                        source_log="files.log",
                        hash_type=hash_type,
                    )

    # -- Suricata mapping ---------------------------------------------------

    def _map_suricata(self, eve_path: Path, evidence_id: str) -> list[Finding]:
        findings: list[Finding] = []
        for alert in suricata.read_alerts(eve_path):
            summary = (
                f"Suricata rule matched (sid {alert.signature_id}): {alert.signature!r} "
                f"[severity {alert.severity}, category {alert.category}]. "
                "This is a confirmed match of the configured ruleset against the captured "
                "traffic — not a determination that the traffic is malicious."
            )
            findings.append(
                Finding.model_validate(
                    {
                        "summary": summary,
                        "timestamp": _iso_utc(alert.timestamp),
                        "evidence_id": evidence_id,
                        "module_id": self.module_id,
                        "output_type": "confirmed",
                    }
                )
            )
        return findings

    # -- artifacts ----------------------------------------------------------

    def _collect_artifacts(
        self,
        evidence: Evidence,
        zeek_out: Path,
        zeek_run: ToolRun,
        suri_out: Path,
        suri_run: ToolRun,
    ) -> list[Artifact]:
        artifacts: list[Artifact] = []
        for name in _ZEEK_LOGS:
            path = zeek_out / name
            if path.is_file():
                artifacts.append(self._artifact(path, evidence.evidence_id, "zeek", zeek_run))
        eve = suri_out / _EVE_JSON
        if eve.is_file():
            artifacts.append(self._artifact(eve, evidence.evidence_id, "suricata", suri_run))
        return artifacts

    def _artifact(self, path: Path, evidence_id: str, tool: str, run: ToolRun) -> Artifact:
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        return Artifact(
            path=path,
            sha256=digest,
            evidence_id=evidence_id,
            attributes={
                "tool": tool,
                "log": path.name,
                "image_ref": run.image_ref,
                "image_digest": run.image_digest,
                "tool_version": run.tool_version,
            },
        )


def _best_hash(record: zeek.FileRecord) -> tuple[str | None, str | None]:
    """Prefer the strongest available hash (sha256 > sha1 > md5)."""
    if record.sha256:
        return record.sha256, "sha256"
    if record.sha1:
        return record.sha1, "sha1"
    if record.md5:
        return record.md5, "md5"
    return None, None


def build_module() -> NetworkModule:
    """Zero-argument factory for registry discovery (entry point ``qaif.modules``)."""
    return NetworkModule(NetworkConfig())
