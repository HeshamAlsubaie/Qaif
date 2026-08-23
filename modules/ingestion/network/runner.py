"""The container-runner seam: how Zeek and Suricata are actually invoked.

The module depends on the :class:`ContainerRunner` protocol, not on Docker, so
unit tests inject a runner that lays down fixture logs and the analysis logic is
tested without pulling images. :class:`DockerContainerRunner` is the real
implementation; it is exercised only by the marked integration test (it needs a
Docker daemon and the pinned images), so its subprocess plumbing is excluded from
coverage.

Zeek and Suricata run as pinned containers, never host installs — the dev host is
macOS/arm64 with no apt (CLAUDE.md §10). Images are pinned by index digest, so
``docker run`` resolves the arm64 sub-manifest natively; no ``--platform`` is
passed and emulation is never forced.
"""

from __future__ import annotations

import subprocess
from pathlib import Path
from typing import Protocol, runtime_checkable

from .config import NetworkConfig, ToolRun
from .errors import ImageUnavailableError

# Bundled Zeek policy that enables SHA256 (as well as MD5/SHA1) on every file.
# Zeek's own hash-all-files enables only MD5+SHA1 (7.0.10), so we load this.
_ZEEK_HASH_SCRIPT = Path(__file__).parent / "zeek_scripts" / "hash-files.zeek"


@runtime_checkable
class ContainerRunner(Protocol):
    """Runs Zeek/Suricata over a pcap, writing logs into *out_dir*."""

    def run_zeek(self, pcap: Path, out_dir: Path) -> ToolRun: ...

    def run_suricata(self, pcap: Path, ruleset: Path, out_dir: Path) -> ToolRun: ...


class DockerContainerRunner:
    """Invoke Zeek and Suricata as pinned Docker containers (real implementation)."""

    def __init__(self, config: NetworkConfig, docker: str = "docker") -> None:
        self._config = config
        self._docker = docker

    def run_zeek(self, pcap: Path, out_dir: Path) -> ToolRun:  # pragma: no cover
        """Run Zeek on *pcap*, emitting JSON logs (with file hashing) into *out_dir*.

        ``LogAscii::use_json=T`` makes ``ts`` an epoch float in unambiguous JSON;
        the bundled ``hash-files.zeek`` populates MD5/SHA1/**SHA256** in files.log
        (Zeek's own hash-all-files omits SHA256); ``-C`` ignores capture checksum
        errors (common in stored pcaps).
        """
        image = self._config.zeek_image
        self._ensure_available(image)
        out_dir.mkdir(parents=True, exist_ok=True)
        version = self._tool_version(image, ["zeek", "--version"])
        proc = self._exec(
            [
                self._docker,
                "run",
                "--rm",
                "-v",
                f"{pcap.resolve()}:/input.pcap:ro",
                "-v",
                f"{_ZEEK_HASH_SCRIPT.resolve()}:/scripts/hash-files.zeek:ro",
                "-v",
                f"{out_dir.resolve()}:/out",
                "-w",
                "/out",
                image,
                "zeek",
                "-C",
                "-r",
                "/input.pcap",
                "LogAscii::use_json=T",
                "/scripts/hash-files.zeek",
            ]
        )
        return self._result(proc, image, version, out_dir)

    def run_suricata(self, pcap: Path, ruleset: Path, out_dir: Path) -> ToolRun:  # pragma: no cover
        """Run Suricata on *pcap* with *ruleset*, emitting eve.json into *out_dir*.

        ``-k none`` disables checksum validation (stored pcaps routinely carry
        wrong offload checksums), ``-S`` loads exactly the configured ruleset.
        """
        image = self._config.suricata_image
        self._ensure_available(image)
        out_dir.mkdir(parents=True, exist_ok=True)
        version = self._tool_version(image, ["suricata", "-V"])
        proc = self._exec(
            [
                self._docker,
                "run",
                "--rm",
                "-v",
                f"{pcap.resolve()}:/input.pcap:ro",
                "-v",
                f"{ruleset.resolve()}:/rules/suricata.rules:ro",
                "-v",
                f"{out_dir.resolve()}:/out",
                image,
                "suricata",
                "-r",
                "/input.pcap",
                "-S",
                "/rules/suricata.rules",
                "-l",
                "/out",
                "-k",
                "none",
            ]
        )
        return self._result(proc, image, version, out_dir)

    # -- helpers (docker-dependent; covered by the integration test only) ----

    def _result(  # pragma: no cover
        self, proc: subprocess.CompletedProcess[str], image: str, version: str, out_dir: Path
    ) -> ToolRun:
        return ToolRun(
            returncode=proc.returncode,
            stdout=proc.stdout,
            stderr=proc.stderr,
            image_ref=image,
            image_digest=self._image_digest(image),
            tool_version=version,
            output_dir=out_dir,
        )

    def _exec(self, cmd: list[str]) -> subprocess.CompletedProcess[str]:  # pragma: no cover
        try:
            return subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=self._config.docker_timeout_seconds,
                check=False,
            )
        except FileNotFoundError as exc:
            raise ImageUnavailableError(f"docker binary {self._docker!r} not found: {exc}") from exc

    def _ensure_available(self, image: str) -> None:  # pragma: no cover
        if self._exec([self._docker, "image", "inspect", image]).returncode == 0:
            return
        pull = self._exec([self._docker, "pull", image])
        if pull.returncode != 0:
            raise ImageUnavailableError(
                f"image {image!r} is unavailable and could not be pulled: {pull.stderr.strip()}"
            )

    def _tool_version(self, image: str, version_cmd: list[str]) -> str:  # pragma: no cover
        proc = self._exec([self._docker, "run", "--rm", image, *version_cmd])
        return " ".join((proc.stdout + proc.stderr).split()) or "unknown"

    def _image_digest(self, image: str) -> str:  # pragma: no cover
        proc = self._exec(
            [self._docker, "image", "inspect", image, "--format", "{{index .RepoDigests 0}}"]
        )
        return proc.stdout.strip() or image
