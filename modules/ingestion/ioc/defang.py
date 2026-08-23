"""Refang defanged indicators back to their live form before entity construction.

Defanging is how analysts write indicators without creating clickable/resolvable
live values in a report: ``hxxp://``, ``1.1.1[.]1``, ``example[dot]com``,
``user[at]example.com``, bracketed scheme separators. This module recognizes all
of those and refangs a *matched substring* to its live form.

Refanging is applied ONLY to a matched IOC substring, never to the whole
document: rewriting the document would shift every byte offset and destroy the
provenance an investigator needs to locate the indicator in the source. The
literal source substring (the defanged form) is preserved separately as the
entity's ``raw_match``; ``refang`` produces the live ``value`` from it.
"""

from __future__ import annotations

import re

# Order matters only where one token is a prefix of another; the sets below are
# disjoint enough that these run independently.
_HXXP = re.compile(r"h[xX][xX]p")
_DOT_WORD = re.compile(r"[\[(]\s*dot\s*[\])]", re.IGNORECASE)
_AT_WORD = re.compile(r"[\[(]\s*at\s*[\])]", re.IGNORECASE)


def refang(text: str) -> str:
    """Return *text* with defang obfuscations rewritten to their live form.

    Recognizes: ``hxxp``/``hXXp`` schemes, bracketed scheme separators
    (``[://]``, ``[:]//``), bracketed/parenthesized dots (``[.]``, ``(.)``) and
    the word forms ``[dot]``/``(dot)``, and the ``@`` word forms
    ``[at]``/``(at)``. Idempotent on already-live text.
    """
    result = text
    result = result.replace("[://]", "://").replace("(://)", "://")
    result = result.replace("[:]", ":").replace("(:)", ":")
    result = result.replace("[//]", "//").replace("(//)", "//")
    result = _DOT_WORD.sub(".", result)
    result = result.replace("[.]", ".").replace("(.)", ".")
    result = _AT_WORD.sub("@", result)
    result = _HXXP.sub("http", result)
    return result
