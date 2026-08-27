"""Celery task wrapper for keyword collection — long-running fan-out, with progress.

A keyword collection fans out network calls across several connectors and is not a blocking
request, so it runs as a Celery task that reports coarse progress via ``self.update_state``
(wired from the module's progress callback), mirroring the crypto tracer. The broker/backend
come from the environment (R7) and default to in-process transports so importing this module
opens no connection. The real work lives in
:class:`~modules.analysis.keyword_collection.module.KeywordCollectionModule`; the task only
adapts arguments, wires progress, and returns a small serializable summary — the entities,
relationships, and findings are persisted by the core, not shipped over the result backend.
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

from celery import Celery

from core.evidence.view import EvidenceView

from .config import KeywordCollectionConfig
from .module import KeywordCollectionModule

celery_app = Celery(
    "qaif",
    broker=os.environ.get("CELERY_BROKER_URL") or os.environ.get("REDIS_URL") or "memory://",
    backend=os.environ.get("CELERY_RESULT_BACKEND") or "cache+memory://",
)


@celery_app.task(bind=True, name="analysis.keyword_collection.collect")  # type: ignore[untyped-decorator]
def collect_keyword_task(
    self: Any,  # noqa: ANN401 (Celery bound-task self)
    *,
    evidence_id: str,
    sha256: str,
    copy_path: str,
    original_filename: str,
    evidence_type: str,
    size_bytes: int,
) -> dict[str, int]:
    """Run a keyword collection for one evidence reference, reporting progress.

    Args mirror the read-only Evidence view (the caller has already produced the verified copy at
    ``copy_path``). Returns a count summary only.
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
    module = KeywordCollectionModule(KeywordCollectionConfig.from_env())
    workdir = Path(copy_path).parent / f"keyword-collection-{evidence_id}"
    result = module.analyze(evidence, workdir, progress=report)
    return {
        "entities": len(result.entities),
        "relationships": len(result.relationships),
        "findings": len(result.findings),
        "artifacts": len(result.artifacts),
    }
