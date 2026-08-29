"""CVE search sources for the IOC-lookup engine (``lookup.cve``).

A CVE is just another searchable artifact: detected in :mod:`modules.lookup.detect`, routed by the
dispatcher to these sources, and returned under the SAME external-claim tier discipline as every
other lookup. NVD is the authoritative backbone (free, keyless); OTX and VirusTotal add threat-intel
context; MISP and OpenCTI are dormant-by-default and light up when configured. Read-only throughout.
"""

from __future__ import annotations

from .config import CveConfig
from .report import (
    CveReport,
    CveSource,
    cve_report_from_dict,
    cve_report_to_dict,
)
from .sources import (
    CachingCveSource,
    MispCveSource,
    NvdSource,
    OpenCtiCveSource,
    OtxCveSource,
    VirusTotalCveSource,
)

__all__ = [
    "CachingCveSource",
    "CveConfig",
    "CveReport",
    "CveSource",
    "MispCveSource",
    "NvdSource",
    "OpenCtiCveSource",
    "OtxCveSource",
    "VirusTotalCveSource",
    "cve_report_from_dict",
    "cve_report_to_dict",
]
