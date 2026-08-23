"""IOC ingestion module (Layer 1): extract confirmed indicators from text.

The first :class:`~core.contracts.ForensicModule` in the project
(``module_id = "ingestion.ioc"``, ``output_type = "confirmed"``). Public surface:
the module, its config, and the zero-argument discovery factory.
"""

from __future__ import annotations

from .config import IocConfig
from .errors import IocError, YaraConfigurationError
from .module import IocModule, build_module
from .yara_scan import YaraMatch, YaraScanner

__all__ = [
    "IocConfig",
    "IocError",
    "IocModule",
    "YaraConfigurationError",
    "YaraMatch",
    "YaraScanner",
    "build_module",
]
