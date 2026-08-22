"""Module discovery and registration.

The registry is the single place modules are made known to the platform. It
rejects a module whose ``module_id`` is not unique, or whose ``output_type`` is
not exactly ``"confirmed"`` or ``"probabilistic"``.
"""

from __future__ import annotations

from collections.abc import Iterable, Iterator
from importlib.metadata import EntryPoint, entry_points

from .common import VALID_OUTPUT_TYPES
from .module import ForensicModule


class DuplicateModuleError(ValueError):
    """Raised when a module_id is already registered."""


class InvalidOutputTypeError(ValueError):
    """Raised when a module declares an output_type outside the allowed set."""


def _iter_entry_points(group: str) -> Iterable[EntryPoint]:
    """Yield entry points for *group*. Isolated so tests can substitute it."""
    return entry_points(group=group)


class ModuleRegistry:
    """An in-memory registry of forensic modules, keyed by ``module_id``."""

    def __init__(self) -> None:
        self._modules: dict[str, ForensicModule] = {}

    def register(self, module: ForensicModule) -> None:
        """Register *module*, rejecting a blank/duplicate id or bad output_type."""
        module_id = module.module_id
        if not isinstance(module_id, str) or not module_id:
            raise ValueError("module_id must be a non-empty string")
        if module.output_type not in VALID_OUTPUT_TYPES:
            raise InvalidOutputTypeError(
                f"module {module_id!r} declares output_type {module.output_type!r}; "
                "must be 'confirmed' or 'probabilistic'"
            )
        if module_id in self._modules:
            raise DuplicateModuleError(f"module_id {module_id!r} is already registered")
        self._modules[module_id] = module

    def register_all(self, modules: Iterable[ForensicModule]) -> None:
        for module in modules:
            self.register(module)

    def discover(self, group: str = "qaif.modules") -> int:
        """Load and register modules published under *group* entry points.

        Each entry point must resolve to a zero-argument factory returning a
        ForensicModule. Returns the number of modules registered.
        """
        count = 0
        for entry_point in _iter_entry_points(group):
            factory = entry_point.load()
            self.register(factory())
            count += 1
        return count

    def get(self, module_id: str) -> ForensicModule:
        return self._modules[module_id]

    def __contains__(self, module_id: object) -> bool:
        return module_id in self._modules

    def __len__(self) -> int:
        return len(self._modules)

    def __iter__(self) -> Iterator[ForensicModule]:
        return iter(self._modules.values())
