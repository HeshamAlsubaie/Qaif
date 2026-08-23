"""Network ingestion module (Layer 1): Zeek + Suricata over a PCAP.

``module_id = "ingestion.network"``, ``output_type = "confirmed"``. Public
surface: the module, its config, the container-runner seam, errors, and the
zero-argument discovery factory. The Celery task lives in ``.tasks`` and is
imported separately so the package does not require a broker to be used.
"""

from __future__ import annotations

from .config import NetworkConfig, ToolRun
from .errors import (
    ImageUnavailableError,
    MissingLogError,
    NetworkError,
    RulesetError,
    ToolExecutionError,
)
from .module import NetworkModule, build_module
from .runner import ContainerRunner, DockerContainerRunner

__all__ = [
    "ContainerRunner",
    "DockerContainerRunner",
    "ImageUnavailableError",
    "MissingLogError",
    "NetworkConfig",
    "NetworkError",
    "NetworkModule",
    "RulesetError",
    "ToolExecutionError",
    "ToolRun",
    "build_module",
]
