"""Exceptions for the IOC ingestion module. Failures surface, never swallowed."""

from __future__ import annotations


class IocError(Exception):
    """Base class for IOC-module failures."""


class YaraConfigurationError(IocError):
    """A YARA ruleset was configured but is missing or unreadable.

    Never a silent skip: a configured-but-unreadable ruleset means scanning did
    not happen, and reporting success in that case would hide a gap in coverage.
    """
