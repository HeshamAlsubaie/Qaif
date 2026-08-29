"""Configuration for the CVE sources: NVD, and the dormant-by-default MISP/OpenCTI backends.

NVD is FREE and KEYLESS — ``nvd_api_key`` is optional and, when present, only raises the rate
limit. MISP and OpenCTI are configuration for self-hosted services: when their URL/credential is
unset the corresponding source is DORMANT (returns ``not_configured``, never an error). All values
live only in the environment (R7); the names appear in ``.env.example``.

OTX and VirusTotal CVE context reuse the OSINT / classifier configs the lookup engine already loads
(their URLs and keys), so this config only owns what is new: NVD, MISP, OpenCTI.
"""

from __future__ import annotations

import os
from dataclasses import dataclass

# The NVD 2.0 single-CVE endpoint. Public, keyless; a key (if set) only lifts the rate limit.
DEFAULT_NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"


@dataclass(frozen=True)
class CveConfig:
    """Runtime configuration for the CVE sources.

    * ``nvd_url`` — the NVD 2.0 base endpoint (``?cveId=`` is appended per lookup).
    * ``nvd_api_key`` — OPTIONAL. Keyless works; a key only raises NVD's rate limit (R7).
    * ``misp_url`` / ``misp_key`` — a self-hosted MISP; unset -> the MISP source is dormant.
    * ``opencti_url`` / ``opencti_token`` — a self-hosted OpenCTI; unset -> dormant.
    """

    nvd_url: str = DEFAULT_NVD_URL
    nvd_api_key: str | None = None
    misp_url: str | None = None
    misp_key: str | None = None
    opencti_url: str | None = None
    opencti_token: str | None = None

    @property
    def misp_configured(self) -> bool:
        """MISP is usable only when both URL and key are present."""
        return bool(self.misp_url and self.misp_key)

    @property
    def opencti_configured(self) -> bool:
        """OpenCTI is usable only when both URL and token are present."""
        return bool(self.opencti_url and self.opencti_token)

    @classmethod
    def from_env(cls) -> CveConfig:
        """Build config from the environment (values never hardcoded, R7).

        Reuses the CTI module's ``MISP_URL``/``MISP_KEY``/``OPENCTI_URL``/``OPENCTI_TOKEN`` names so
        a single MISP/OpenCTI configuration serves both the CTI ingestion module and CVE search.
        """
        return cls(
            nvd_url=os.environ.get("NVD_URL") or DEFAULT_NVD_URL,
            nvd_api_key=os.environ.get("NVD_API_KEY") or None,
            misp_url=os.environ.get("MISP_URL") or None,
            misp_key=os.environ.get("MISP_KEY") or None,
            opencti_url=os.environ.get("OPENCTI_URL") or None,
            opencti_token=os.environ.get("OPENCTI_TOKEN") or None,
        )
