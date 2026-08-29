"""The CVE-source seam: one normalized report shape, swappable backends.

A CVE is just another searchable artifact in the IOC-lookup engine, so it gets the same seam the
reputation and OSINT artifacts already have: the dispatcher is written against
:class:`CveSource` — *CVE id -> what this source says about it* — and knows nothing about which API
answered. Each backend normalizes into :class:`CveReport`.

The tier discipline is unchanged and non-negotiable: a CVE lookup is INTELLIGENCE, not adjudicated
QAIF evidence. Even NVD — the authoritative backbone — is an EXTERNAL-SOURCE CLAIM: the dispatcher
stamps every :class:`~modules.lookup.result.SourceResult` with ``tier=external-source-claim`` and
``confirmed=False``. We cite NVD; we do not "confirm" a CVSS score in QAIF's evidentiary sense.

Three honest per-source states, mirroring the rest of the engine:

* ``present=True``  -> the source had data on the CVE (``ok`` upstream);
* ``present=False`` + ``configured=True``  -> the source was reached and had nothing (``not_found``:
  an unknown/reserved CVE is a finding, never fabricated data);
* ``configured=False`` -> the source is intentionally DORMANT — its URL/credential is unset — so it
  was never called (``not_configured``: honest "not wired up", not an error, mirroring the CTI
  module's "an absent OpenCTI/MISP is never fatal"). It lights up with zero code change once set.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Protocol, runtime_checkable


@dataclass(frozen=True)
class CveReport:
    """A backend-agnostic answer: whether the source has data on the CVE, and what it said.

    ``present`` is the single fact the dispatcher branches on for the ok/not_found call. ``status``
    is the source's normalized token kept for provenance. ``configured`` is ``False`` ONLY for a
    dormant source (unset URL/credential) that was deliberately not queried — its ``present`` is
    ``False`` and ``metadata`` empty, and the dispatcher renders it as ``not_configured`` (never an
    error, never invented data). ``metadata`` is the source-specific structured payload (CVSS,
    description, CPE, references, dates, CISA-KEV for NVD; pulses/associations for OTX; etc.).
    """

    source: str
    present: bool
    status: str
    configured: bool = True
    metadata: dict[str, Any] = field(default_factory=dict)

    @classmethod
    def not_configured(cls, source: str, detail: str) -> CveReport:
        """A dormant source's honest 'not wired up' report — no network call, no fabricated data."""
        return cls(
            source=source,
            present=False,
            status="not_configured",
            configured=False,
            metadata={"detail": detail},
        )


@runtime_checkable
class CveSource(Protocol):
    """The engine's view of a CVE source: CVE id -> a normalized :class:`CveReport`.

    ``family`` groups the source in the unified result envelope (``vulnerability`` for NVD, the
    context sources reuse their existing families). ``source_name`` names the service that answered.
    """

    source_name: str
    family: str

    def lookup(self, cve_id: str) -> CveReport: ...


def cve_report_to_dict(report: CveReport) -> dict[str, Any]:
    """Serialize a :class:`CveReport` to a JSON-safe dict (the dispatcher payload / cache value)."""
    return {
        "source": report.source,
        "present": report.present,
        "status": report.status,
        "configured": report.configured,
        "metadata": report.metadata,
    }


def cve_report_from_dict(data: dict[str, Any]) -> CveReport:
    """Reconstruct a :class:`CveReport` from :func:`cve_report_to_dict` output (round-trip)."""
    return CveReport(
        source=data["source"],
        present=data["present"],
        status=data["status"],
        configured=data.get("configured", True),
        metadata=data.get("metadata") or {},
    )
