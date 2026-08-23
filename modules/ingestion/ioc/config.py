"""Configuration for the IOC module: the benign allowlist and YARA ruleset.

No secrets here (R7) — an allowlist of benign domains and a filesystem path to a
YARA ruleset are configuration, supplied by the caller.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path

from core.contracts import EntityType, normalize_value


def _normalize_allowlist(domains: Iterable[str]) -> frozenset[str]:
    """Canonicalize allowlist domains with the *contract* normalizer.

    The allowlist is matched against normalized domains, so it must be normalized
    the same way (delegated to ``core.contracts``) — otherwise ``Example.COM`` in
    the allowlist would fail to exclude the emitted ``example.com``.
    """
    return frozenset(normalize_value(EntityType.DOMAIN, d) for d in domains if d and d.strip())


@dataclass(frozen=True)
class IocConfig:
    """Runtime configuration for :class:`~modules.ingestion.ioc.module.IocModule`.

    * ``benign_domain_allowlist`` — domains (and their subdomains) to exclude from
      entity output and record in the exclusion artifact. Normalized on
      construction so matching is apples-to-apples.
    * ``yara_rules_path`` — path to a YARA ruleset. When set, it is compiled and
      run against the evidence file; when unset, YARA simply does not run (that is
      "not configured", not a silent skip). A configured-but-unreadable path is a
      hard failure.
    """

    benign_domain_allowlist: frozenset[str] = field(default_factory=frozenset)
    yara_rules_path: Path | None = None

    @classmethod
    def build(
        cls,
        *,
        benign_domains: Iterable[str] = (),
        yara_rules_path: Path | str | None = None,
    ) -> IocConfig:
        """Construct a config, normalizing the allowlist and coercing the path."""
        return cls(
            benign_domain_allowlist=_normalize_allowlist(benign_domains),
            yara_rules_path=Path(yara_rules_path) if yara_rules_path is not None else None,
        )
