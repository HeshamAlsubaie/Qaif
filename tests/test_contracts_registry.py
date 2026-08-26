"""Tests for core.contracts.registry — module discovery and registration."""

import pytest

import core.contracts.registry as registry_module
from core.contracts import ModuleResult
from core.contracts.registry import (
    DuplicateModuleError,
    InvalidOutputTypeError,
    ModuleRegistry,
)


class DummyModule:
    """A minimal object that structurally satisfies the ForensicModule protocol."""

    def __init__(self, module_id, output_type="confirmed"):
        self.module_id = module_id
        self.module_version = "1.0.0"
        self.output_type = output_type

    def supports(self, evidence):
        return True

    def analyze(self, evidence, workdir):
        return ModuleResult(output_type=self.output_type)


def test_register_and_get():
    registry = ModuleRegistry()
    module = DummyModule("network.zeek")
    registry.register(module)
    assert registry.get("network.zeek") is module
    assert "network.zeek" in registry
    assert len(registry) == 1


def test_duplicate_module_id_rejected():
    registry = ModuleRegistry()
    registry.register(DummyModule("network.zeek"))
    with pytest.raises(DuplicateModuleError):
        registry.register(DummyModule("network.zeek"))


def test_undeclared_output_type_rejected():
    registry = ModuleRegistry()
    with pytest.raises(InvalidOutputTypeError):
        registry.register(DummyModule("bad.module", output_type="guess"))


def test_empty_module_id_rejected():
    registry = ModuleRegistry()
    with pytest.raises(ValueError, match="module_id"):
        registry.register(DummyModule(""))


def test_get_unknown_module_raises_keyerror():
    with pytest.raises(KeyError):
        ModuleRegistry().get("does.not.exist")


def test_register_all():
    registry = ModuleRegistry()
    registry.register_all([DummyModule("a"), DummyModule("b")])
    assert len(registry) == 2


def test_iteration_yields_registered_modules():
    registry = ModuleRegistry()
    modules = [DummyModule("a"), DummyModule("b")]
    registry.register_all(modules)
    assert set(registry) == set(modules)


def test_discover_loads_entry_points(monkeypatch):
    class FakeEntryPoint:
        def __init__(self, factory):
            self._factory = factory

        def load(self):
            return self._factory

    def fake_iter(group):
        assert group == "qaif.modules"
        return [FakeEntryPoint(lambda: DummyModule("discovered.one"))]

    monkeypatch.setattr(registry_module, "_iter_entry_points", fake_iter)
    registry = ModuleRegistry()
    count = registry.discover()
    assert count == 1
    assert "discovered.one" in registry
