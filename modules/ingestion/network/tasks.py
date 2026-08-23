"""Celery task wrapper for network ingestion — long-running, with progress.

Large PCAPs are routine, so analysis runs as a Celery task rather than a blocking
request. The task reports coarse progress via ``self.update_state`` (wired from the
module's progress callback) so a caller can poll a percentage instead of waiting.

The broker/backend come from the environment (R7); they default to in-process
transports so importing this module never opens a connection. The real work lives
in :class:`~modules.ingestion.network.module.NetworkModule` — the task only
adapts arguments, wires progress, and returns a serializable summary.
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

from celery import Celery

from core.evidence.view import EvidenceView

from .config import NetworkConfig
from .module import NetworkModule
from .runner import ContainerRunner, DockerContainerRunner

celery_app = Celery(
    "qaif",
    broker=os.environ.get("CELERY_BROKER_URL") or os.environ.get("REDIS_URL") or "memory://",
    backend=os.environ.get("CELERY_RESULT_BACKEND") or "cache+memory://",
)


def _build_runner(config: NetworkConfig) -> ContainerRunner:  # pragma: no cover
    """Construct the production container runner. Overridden in tests."""
    return DockerContainerRunner(config)


@celery_app.task(bind=True, name="ingestion.network.analyze_pcap")  # type: ignore[untyped-decorator]
def analyze_pcap_task(
    self: Any,  # noqa: ANN401 (Celery bound-task self)
    *,
    evidence_id: str,
    sha256: str,
    copy_path: str,
    original_filename: str,
    evidence_type: str,
    size_bytes: int,
    suricata_ruleset_path: str | None = None,
) -> dict[str, int]:
    """Run network ingestion for one evidence item, reporting progress.

    Args mirror the read-only Evidence view (the caller has already produced the
    verified copy at ``copy_path``). Returns a small count summary; the entities,
    relationships, findings, and artifacts themselves are persisted by the core,
    not returned over the result backend.
    """

    def report(message: str, percent: int) -> None:
        self.update_state(state="PROGRESS", meta={"message": message, "percent": percent})

    evidence = EvidenceView(
        evidence_id=evidence_id,
        sha256=sha256,
        copy_path=Path(copy_path),
        original_filename=original_filename,
        evidence_type=evidence_type,
        size_bytes=size_bytes,
    )
    config = NetworkConfig.build(suricata_ruleset_path=suricata_ruleset_path)
    module = NetworkModule(config, runner=_build_runner(config))
    workdir = Path(copy_path).parent / f"network-analysis-{evidence_id}"
    result = module.analyze(evidence, workdir, progress=report)
    return {
        "entities": len(result.entities),
        "relationships": len(result.relationships),
        "findings": len(result.findings),
        "artifacts": len(result.artifacts),
    }
