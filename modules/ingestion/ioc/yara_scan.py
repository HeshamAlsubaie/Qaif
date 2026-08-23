"""YARA scanning: a small seam so the engine is injectable and testable.

The module depends on the :class:`YaraScanner` protocol, not on ``yara`` directly.
The default implementation binds to ``yara-python`` lazily (an optional native
dependency), so the module imports and its non-YARA behaviour is testable without
libyara installed, while tests can inject a stub scanner to exercise finding
emission deterministically.

Readability of the ruleset is checked by the caller *before* the scanner runs, so
a configured-but-unreadable ruleset fails loudly regardless of the scanner.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Protocol, runtime_checkable


@dataclass(frozen=True)
class YaraMatch:
    """One YARA rule match: the rule name and the byte offsets it matched at."""

    rule: str
    offsets: tuple[int, ...]


@runtime_checkable
class YaraScanner(Protocol):
    """Compiles *rules_path* and scans *target*, returning the matches."""

    def scan(self, rules_path: Path, target: Path) -> list[YaraMatch]: ...


class YaraPythonScanner:
    """Default scanner backed by ``yara-python`` (imported lazily)."""

    def scan(self, rules_path: Path, target: Path) -> list[YaraMatch]:  # pragma: no cover
        # Requires the optional native `yara-python`; exercised only when libyara
        # is installed, hence excluded from coverage. Tests inject a stub scanner.
        import yara  # noqa: PLC0415 (lazy: optional native dependency)

        rules = yara.compile(filepath=str(rules_path))
        results: list[YaraMatch] = []
        for match in rules.match(str(target)):
            offsets: list[int] = []
            for string_match in match.strings:
                # yara-python >= 4.3 exposes .instances; older returns tuples.
                instances = getattr(string_match, "instances", None)
                if instances is None:
                    offsets.append(string_match[0])
                else:
                    offsets.extend(instance.offset for instance in instances)
            results.append(YaraMatch(rule=match.rule, offsets=tuple(sorted(offsets))))
        return results
