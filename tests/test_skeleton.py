"""Skeleton smoke test: proves the §8 package layout is importable.

No business logic is exercised here — this only guards the scaffold so that
`make test` collects at least one test and the top-level packages import.
"""

import importlib

import pytest

TOP_LEVEL_PACKAGES = [
    "core",
    "core.contracts",
    "core.evidence",
    "core.cases",
    "core.audit",
    "core.db",
    "modules",
    "modules.ingestion",
    "modules.analysis",
    "correlation",
    "agent",
    "api",
]


@pytest.mark.parametrize("name", TOP_LEVEL_PACKAGES)
def test_package_imports(name: str) -> None:
    assert importlib.import_module(name) is not None
