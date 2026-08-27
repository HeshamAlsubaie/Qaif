"""Secret redaction for URLs and error text (R7 / CLAUDE.md §9).

Two of this module's four sources carry the API key *inside the URL* — Shodan puts it
in the ``key=<SHODAN_API_KEY>`` query parameter, and IPQualityScore puts it in the URL
*path segment* ``/ip/{IPQUALITYSCORE_API_KEY}/{ip}``. The shared
:class:`~modules.analysis.crypto.http.JsonHttpClient` embeds the request URL verbatim in
the ``DataSourceError`` / ``RateLimitedError`` it raises on failure, and any of those
messages could reach a log line or a :class:`~core.contracts.ModuleError`. A key must
NEVER appear there.

:func:`redact_secrets` takes the actual secret *values* and replaces every literal
occurrence of each with a fixed placeholder. Redacting by value (not by parsing the URL)
is deliberately the bulletproof approach: it removes the key no matter where it sits —
query string, path segment, urlencoded form, or a bare mention in an exception — and can
never be defeated by an unexpected URL shape. A source constructs its real URL with the
key, then wraps the network call so anything it raises is passed through this function
before it can be seen.
"""

from __future__ import annotations

from collections.abc import Iterable

# The visible marker left where a secret was. Distinctive so a redaction is auditable in
# a log ("the key was here and was removed") rather than looking like missing data.
REDACTION_PLACEHOLDER = "«REDACTED»"  # noqa: RUF001 — intentional non-ASCII marker


def redact_secrets(text: str, secrets: Iterable[str | None]) -> str:
    """Return *text* with every non-empty secret in *secrets* replaced by a placeholder.

    Empty/``None`` secrets are ignored (an unset key cannot leak). Longer secrets are
    substituted first so a secret that contains a shorter one is fully masked. Idempotent:
    re-redacting already-redacted text is a no-op.
    """
    result = text
    for secret in sorted((s for s in secrets if s), key=len, reverse=True):
        if secret in result:
            result = result.replace(secret, REDACTION_PLACEHOLDER)
    return result
