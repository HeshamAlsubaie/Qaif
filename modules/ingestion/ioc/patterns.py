"""Compiled detection patterns for IOC extraction.

Every pattern is *defang-aware*: separators may appear live (``.``, ``:``, ``@``,
``://``) or defanged (``[.]``, ``(.)``, ``[dot]``, ``[at]``, ``[://]``, ``[:]``),
so an indicator is detected in the exact form it appears in the source. The
matched substring is refanged (see :mod:`.defang`) only after detection, so byte
offsets always point at the literal source text.

Detection is deliberately paired with validation elsewhere (IP addresses are
parsed with :mod:`ipaddress`, hashes are length-classified): these patterns cast
a defang-tolerant net, and the caller confirms each catch, which keeps the
regexes readable and pushes correctness onto real parsers.
"""

from __future__ import annotations

import re

# --- defang-aware separator tokens -----------------------------------------

# A dot: live, bracketed/parenthesized, or the word form [dot]/(dot).
_DOT = r"(?:(?i:\[dot\]|\(dot\))|\[\.\]|\(\.\)|\.)"
# An @: live, bracketed, or the word form [at]/(at).
_AT = r"(?:(?i:\[at\]|\(at\))|\[@\]|\(@\)|@)"

# --- hostnames --------------------------------------------------------------

# A DNS label: alphanumeric, internal hyphens allowed, 1..63 chars.
_LABEL = r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
# A TLD: alphabetic, 2..24 chars (punycode xn-- handled as an ASCII label above).
_TLD = r"[A-Za-z]{2,24}"
# host = one-or-more (label dot) followed by a TLD.
_HOST = rf"(?:{_LABEL}{_DOT})+{_TLD}"

# --- IP addresses -----------------------------------------------------------

_OCTET = r"(?:25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])"
# IPv4 with defang-aware dots, not embedded in a longer word/number run.
_IPV4 = rf"(?<![\w.]){_OCTET}{_DOT}{_OCTET}{_DOT}{_OCTET}{_DOT}{_OCTET}(?![\w.])"

# IPv6: a permissive hex/colon candidate (colon may be defanged as [:]) requiring
# at least one colon token, validated with ipaddress by the caller. The shape
# `hex{0,4}(colon hex{0,4})+` has only bounded/non-overlapping quantifiers, so it
# is linear (no catastrophic backtracking) even on long hex-only input.
_COLON = r"(?::|\[:\])"
_IPV6 = rf"(?<![\w:.\]])[0-9A-Fa-f]{{0,4}}(?:{_COLON}[0-9A-Fa-f]{{0,4}})+"

# --- URLs -------------------------------------------------------------------

# scheme: http/https/ftp/ftps, live or hxxp-defanged (re.I makes xx match XX).
_SCHEME = r"(?i:h(?:tt|xx)ps?|ftps?)"
# scheme separator: ://, [://], or [:]// etc.
_SEP = r"(?:\[://\]|(?::|\[:\])(?://|\[//\]))"
_URL_HOST = rf"(?:{_HOST}|{_OCTET}{_DOT}{_OCTET}{_DOT}{_OCTET}{_DOT}{_OCTET}|\[[0-9A-Fa-f:]+\])"
# path/query/fragment: everything up to whitespace or a quote/angle bracket.
_URL_TAIL = r"(?::\d{1,5})?(?:[/?#][^\s<>\"'`]*)?"
_URL = rf"{_SCHEME}{_SEP}(?:[^\s/@]+@)?(?P<host>{_URL_HOST}){_URL_TAIL}"

# --- email ------------------------------------------------------------------

_EMAIL_LOCAL = r"[A-Za-z0-9._%+\-]+"
_EMAIL = rf"(?<![\w.]){_EMAIL_LOCAL}{_AT}{_HOST}(?![\w])"

# --- file hashes ------------------------------------------------------------

# 64/40/32 hex, longest first, not part of a longer alnum/base64 run.
_HASH = (
    r"(?<![0-9A-Za-z+/=])"
    r"(?:[0-9A-Fa-f]{64}|[0-9A-Fa-f]{40}|[0-9A-Fa-f]{32})"
    r"(?![0-9A-Za-z+/=])"
)

# --- wallets ----------------------------------------------------------------

# EVM: 0x + exactly 40 hex, not part of a longer hex run (would be a tx hash).
_EVM = r"(?<![0-9A-Za-z])0x[0-9A-Fa-f]{40}(?![0-9A-Za-z])"
# Bitcoin: base58 P2PKH/P2SH (leading 1 or 3) or bech32 (bc1...). Case-sensitive:
# base58 excludes 0/O/I/l, so this pattern must NOT be compiled case-insensitively.
_BTC = (
    r"(?<![0-9A-Za-z])"
    r"(?:[13][a-km-zA-HJ-NP-Z1-9]{25,34}|bc1[ac-hj-np-z02-9]{11,71})"
    r"(?![0-9A-Za-z])"
)

# --- Windows named objects --------------------------------------------------

# Registry keys must start with a hive prefix — this is what separates them from
# ordinary filesystem paths (C:\..., \\server\share), which have no hive.
_REGISTRY = (
    r"(?i:HKEY_LOCAL_MACHINE|HKEY_CURRENT_USER|HKEY_CLASSES_ROOT|HKEY_CURRENT_CONFIG"
    r"|HKEY_USERS|HKLM|HKCU|HKCR|HKCC|HKU)"
    r"\\[^\s\"'<>|]+"
)
# Mutexes: the Windows named-object namespaces are self-delimiting anchors.
_MUTEX = r"(?i:Global|Local|Session\\[0-9]+)\\[A-Za-z0-9._:{}\-]+"

# --- compiled --------------------------------------------------------------

RE_URL = re.compile(_URL)
RE_EMAIL = re.compile(_EMAIL)
RE_IPV4 = re.compile(_IPV4)
RE_IPV6 = re.compile(_IPV6)
RE_HASH = re.compile(_HASH)
RE_EVM = re.compile(_EVM)
RE_BTC = re.compile(_BTC)  # NB: no re.IGNORECASE — base58 is case-sensitive.
RE_REGISTRY = re.compile(_REGISTRY)
RE_MUTEX = re.compile(_MUTEX)
RE_DOMAIN = re.compile(_HOST)

# A version-ish prefix immediately before an IPv4 candidate ("version 10.0.0.1",
# "v4.2.1.8"): these are dotted-decimal versions, not addresses.
RE_VERSION_PREFIX = re.compile(r"(?i)\b(?:v|ver|rev|version|release|build)\s*\.?\s*$")

# File extensions that make "name.ext" a filename, not a domain. A few (zip, mov)
# are also real TLDs — an accepted, documented ambiguity resolved toward filename.
FILE_EXTENSIONS = frozenset(
    {
        "txt",
        "pdf",
        "doc",
        "docx",
        "xls",
        "xlsx",
        "ppt",
        "pptx",
        "rtf",
        "md",
        "csv",
        "xml",
        "json",
        "yaml",
        "yml",
        "ini",
        "conf",
        "log",
        "html",
        "htm",
        "exe",
        "dll",
        "sys",
        "bin",
        "dat",
        "tmp",
        "lnk",
        "scr",
        "cab",
        "msi",
        "bat",
        "ps1",
        "sh",
        "js",
        "ts",
        "py",
        "zip",
        "rar",
        "7z",
        "tar",
        "gz",
        "png",
        "jpg",
        "jpeg",
        "gif",
        "bmp",
        "ico",
        "mp3",
        "mp4",
        "mov",
        "avi",
        "iso",
        "img",
    }
)
