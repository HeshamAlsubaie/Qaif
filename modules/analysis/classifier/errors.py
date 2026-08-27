"""Exceptions for the malware-classification (reputation-aggregation) module.

Every failure here is a *loud* failure. A lookup that silently degrades — a source
error swallowed, a throttle hidden, a non-``ok`` body parsed as if it were a hit — is
a forensic defect, so each condition raises rather than returning a partial-but-
unmarked result. A hash being *unknown* to a source is NOT a failure: it is a
finding, expressed in the module's output, not an exception.
"""

from __future__ import annotations

# The reputation sources reuse the crypto module's DataSourceError/RateLimitedError so a
# throttle or transport fault surfaces identically to every other external lookup; only
# the reference-parsing failure is classifier-specific. Listed in __all__ below so they are
# an explicit (not implicit) re-export on the classifier's error surface (mypy --strict).
from modules.analysis.crypto.errors import DataSourceError, RateLimitedError

__all__ = [
    "ClassifierError",
    "ClassifierReferenceError",
    "DataSourceError",
    "RateLimitedError",
]


class ClassifierError(Exception):
    """Base class for malware-classification failures."""


class ClassifierReferenceError(ClassifierError):
    """The case reference did not name a usable file hash (or sample) to look up.

    Raised when ``supports()`` accepted the evidence type but the reference payload
    does not carry a valid ``md5``/``sha1``/``sha256`` hex value (or the sample
    evidence carries no ingest SHA-256 to look up).
    """
