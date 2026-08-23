"""Configuration for the network module: pinned tool images and the ruleset.

The Zeek and Suricata images are pinned by tag **and** multi-arch index digest
(CLAUDE.md §10, docs/ENVIRONMENT.md §5): a forensic report must cite exact tool
versions, and a moving tag makes a run irreproducible. Both images publish
linux/arm64 and linux/amd64, so the M4 dev host runs arm64-native and the
Windows/amd64 target runs amd64 — never emulation.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

# Pinned by tag + index (manifest-list) digest. Verified arm64 + amd64 via
# `docker buildx imagetools inspect` on 2026-08-23 (see docs/ENVIRONMENT.md §5).
ZEEK_IMAGE = (
    "zeek/zeek:7.0.10@sha256:7536d65893e2da883523f930abcab4e4ba7f9f1c3d9a9dce4c8345078c1388dd"
)
SURICATA_IMAGE = (
    "jasonish/suricata:7.0@sha256:512d16c29c2b7749be672eb2c21ca4b287c6d03f0a36c804241b7aad0be06972"
)

# The one Zeek log that must exist after a clean run of a non-empty capture. The
# protocol-specific logs (dns/http/ssl/files) are produced only when that traffic
# is present, so their absence is normal and is NOT treated as a missing-log
# failure — treating it as one would itself assert "the traffic wasn't there".
DEFAULT_REQUIRED_ZEEK_LOGS: tuple[str, ...] = ("conn.log",)


@dataclass(frozen=True)
class NetworkConfig:
    """Runtime configuration for :class:`~modules.ingestion.network.module.NetworkModule`.

    * ``suricata_ruleset_path`` — path to the Suricata ruleset. Required for a run;
      a missing/unreadable/None ruleset is a hard failure (never a silent skip).
    * ``zeek_image`` / ``suricata_image`` — pinned, digest-locked tool images.
    * ``required_zeek_logs`` — logs whose absence after a clean run is an error.
    * ``docker_timeout_seconds`` — per-container wall-clock cap.
    """

    suricata_ruleset_path: Path | None = None
    zeek_image: str = ZEEK_IMAGE
    suricata_image: str = SURICATA_IMAGE
    required_zeek_logs: tuple[str, ...] = DEFAULT_REQUIRED_ZEEK_LOGS
    docker_timeout_seconds: int = 1800

    @classmethod
    def build(
        cls,
        *,
        suricata_ruleset_path: Path | str | None = None,
        zeek_image: str = ZEEK_IMAGE,
        suricata_image: str = SURICATA_IMAGE,
        required_zeek_logs: tuple[str, ...] = DEFAULT_REQUIRED_ZEEK_LOGS,
        docker_timeout_seconds: int = 1800,
    ) -> NetworkConfig:
        """Construct a config, coercing the ruleset path."""
        return cls(
            suricata_ruleset_path=(
                Path(suricata_ruleset_path) if suricata_ruleset_path is not None else None
            ),
            zeek_image=zeek_image,
            suricata_image=suricata_image,
            required_zeek_logs=required_zeek_logs,
            docker_timeout_seconds=docker_timeout_seconds,
        )


@dataclass(frozen=True)
class ToolRun:
    """The outcome of one container tool invocation.

    ``image_digest`` and ``tool_version`` are recorded on every derived Artifact so
    the log can be reproduced years later (Prompt 6.3).
    """

    returncode: int
    stdout: str
    stderr: str
    image_ref: str
    image_digest: str
    tool_version: str
    output_dir: Path = field(default_factory=lambda: Path("."))
