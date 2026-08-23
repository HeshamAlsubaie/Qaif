"""Exceptions for the network ingestion module. Failures surface, never swallowed.

Every failure mode of an external tool run is a *loud* failure here: a partial
parse reported as success is a forensic defect, because the investigator would
conclude the traffic simply was not there.
"""

from __future__ import annotations


class NetworkError(Exception):
    """Base class for network-module failures."""


class ImageUnavailableError(NetworkError):
    """A required tool image (Zeek or Suricata) could not be resolved or pulled.

    Raised rather than falling back to emulation or skipping analysis — the dev
    host is arm64 and there is no host install to degrade to.
    """


class RulesetError(NetworkError):
    """The configured Suricata ruleset is missing, unreadable, or not configured."""


class ToolExecutionError(NetworkError):
    """Zeek or Suricata exited non-zero. Carries stderr; no partial logs are parsed."""


class MissingLogError(NetworkError):
    """A required output log was absent after a clean run — refuse to emit partials."""
