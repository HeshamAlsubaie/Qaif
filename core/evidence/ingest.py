"""The evidence ingestion pipeline (Layer 2).

Flow: receive file -> stream SHA-256 -> store in WORM -> create the evidence row
-> write the first ACQUIRED chain-of-custody entry -> emit an event. The evidence
row and its custody origin are created in ONE transaction: if the custody write
fails, the evidence row does not persist — evidence with no custody origin is a
broken chain (R1/R10).

Idempotent per case: re-ingesting the same bytes into the same case links to the
existing evidence row (no duplicate) but still records a fresh custody event. The
same bytes in a DIFFERENT case are a separate evidence record — cases never share
custody.
"""

from __future__ import annotations

import logging
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from core.contracts.common import zone_provenance
from core.db.models import Evidence

from .custody import append_custody_entry
from .hashing import hash_file
from .models import ChainOfCustody, CustodyAction
from .storage import EvidenceStore

_log = logging.getLogger("qaif.evidence.ingest")


@dataclass(frozen=True)
class EvidenceAcquired:
    """Event emitted after an evidence acquisition is committed."""

    evidence_id: int
    case_id: int
    sha256: str
    actor: str
    created: bool


@dataclass(frozen=True)
class IngestResult:
    """Outcome of an ingest call."""

    evidence_id: int
    sha256: str
    storage_uri: str
    custody_id: int
    created: bool  # False when linked to a pre-existing evidence row (idempotent)


EventEmitter = Callable[[EvidenceAcquired], None]


def _log_event(event: EvidenceAcquired) -> None:
    """Default emitter: record the acquisition on the evidence logger."""
    _log.info(
        "evidence ACQUIRED id=%s case=%s sha256=%s by=%s created=%s",
        event.evidence_id,
        event.case_id,
        event.sha256,
        event.actor,
        event.created,
    )


def _write_acquired_custody(
    session: Session,
    *,
    case_id: int,
    evidence_id: int,
    actor: str,
    details: str | None = None,
) -> ChainOfCustody:
    """Append the ACQUIRED custody entry as the genesis of the hash chain (R10).

    Delegates to :func:`core.evidence.custody.append_custody_entry`, so ingestion
    produces a chain that is verifiable from its very first entry. Factored out so
    the ingest transaction's atomicity is directly testable: if this raises, the
    enclosing transaction rolls the evidence row back.
    """
    return append_custody_entry(
        session,
        evidence_id=evidence_id,
        case_id=case_id,
        action=CustodyAction.ACQUIRED,
        actor=actor,
        details=details,
    )


class EvidenceIngestor:
    """Ingests files into the case graph under chain of custody."""

    def __init__(
        self,
        store: EvidenceStore,
        session_factory: sessionmaker[Session],
        emit: EventEmitter = _log_event,
    ) -> None:
        self._store = store
        self._session_factory = session_factory
        self._emit = emit

    def ingest(
        self,
        file_path: Path | str,
        *,
        case_id: int,
        acquired_by: str,
        evidence_type: str,
        original_filename: str | None = None,
        source_description: str | None = None,
        original_timezone: str | None = None,
        acquired_at: datetime | None = None,
    ) -> IngestResult:
        """Ingest *file_path* into *case_id*, returning the resulting evidence ref.

        ``acquired_at`` defaults to now in the host's local zone; its zone is
        recorded in ``acquired_at_original_tz`` per R8. ``original_timezone`` is
        the source system's own clock zone — caller-supplied, nullable, and never
        inferred from the acquisition clock (see docs/ENVIRONMENT.md §10).
        """
        path = Path(file_path)
        sha256 = hash_file(path).sha256
        size_bytes = path.stat().st_size
        filename = original_filename or path.name

        if acquired_at is None:
            acquired_at = datetime.now().astimezone()
        acquired_at_original_tz = zone_provenance(acquired_at)

        with self._session_factory.begin() as session:
            existing = session.scalar(
                select(Evidence).where(Evidence.case_id == case_id, Evidence.sha256 == sha256)
            )
            if existing is not None:
                evidence_id = existing.id
                storage_uri = existing.storage_uri
                created = False
            else:
                # WORM write happens inside the txn; if custody then fails the row
                # rolls back (the content-addressed object is a harmless orphan).
                stored = self._store.store_original(path)
                storage_uri = stored.storage_uri
                evidence = Evidence(
                    case_id=case_id,
                    original_filename=filename,
                    evidence_type=evidence_type,
                    sha256=sha256,
                    size_bytes=size_bytes,
                    storage_uri=storage_uri,
                    storage_version_id=stored.version_id,
                    acquired_at=acquired_at,
                    acquired_at_original_tz=acquired_at_original_tz,
                    acquired_by=acquired_by,
                    source_description=source_description,
                    original_timezone=original_timezone,
                )
                session.add(evidence)
                session.flush()
                evidence_id = evidence.id
                created = True

            custody = _write_acquired_custody(
                session, case_id=case_id, evidence_id=evidence_id, actor=acquired_by
            )
            session.flush()
            custody_id = custody.id

        self._emit(
            EvidenceAcquired(
                evidence_id=evidence_id,
                case_id=case_id,
                sha256=sha256,
                actor=acquired_by,
                created=created,
            )
        )
        return IngestResult(
            evidence_id=evidence_id,
            sha256=sha256,
            storage_uri=storage_uri,
            custody_id=custody_id,
            created=created,
        )
