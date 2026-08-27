"""Force IPv4 for external read-only source calls (docs/ENVIRONMENT.md §14).

Several reputation / OSINT hosts (``mb-api.abuse.ch``, ``www.virustotal.com``,
``api.shodan.io``, ``otx.alienvault.com``, ``api.abuseipdb.com``, …) publish AAAA
records whose IPv6 endpoints time out from some networks — the TLS handshake hangs
until the socket timeout fires (``_ssl.c:993: handshake operation timed out``) —
while their IPv4 endpoints respond normally (``curl -4`` returns HTTP 200/401).
urllib / http.client offer no per-request address-family switch, so a source pins
**IPv4** at the socket layer for these calls.

This util lives in the shared crypto egress layer (alongside
:class:`~modules.analysis.crypto.http.JsonHttpClient`) so every analysis module that
makes an external lookup — the classifier and the OSINT module both do — imports the
*same* pin rather than duplicating the socket dance.

:func:`pin_ipv4` is a context manager that replaces :func:`socket.getaddrinfo` for the
duration of a single lookup, forcing ``AF_INET`` **only for the named host(s)** and
delegating every other host to the original resolver, then restoring it on exit. This
makes the pin intrinsic to the source layer — it applies however the source's
``JsonHttpClient`` was constructed (``socket.create_connection`` inside http.client
looks ``getaddrinfo`` up as a module global at call time, so the patch takes effect for
the real connection). Two properties keep it from "globally breaking IPv6 for other
modules":

* it is scoped and restored (``try/finally``), active only for the millisecond a lookup
  is resolving; and
* it changes resolution for the *named hosts only* — a concurrent resolution of any
  other host during that window is passed straight through unchanged.
"""

from __future__ import annotations

import socket
from collections.abc import Iterator
from contextlib import contextmanager

# The concrete return type of ``socket.getaddrinfo`` (avoids ``Any`` in the wrapper's
# signature so it satisfies ``mypy --strict`` / flake8-annotations). The sockaddr union
# mirrors typeshed's: IPv4, IPv6, and the raw ``(int, bytes)`` form.
_AddrInfo = list[
    tuple[
        socket.AddressFamily,
        socket.SocketKind,
        int,
        str,
        tuple[str, int] | tuple[str, int, int, int] | tuple[int, bytes],
    ]
]


@contextmanager
def pin_ipv4(*hosts: str | None) -> Iterator[None]:
    """Resolve *hosts* to IPv4 (``AF_INET``) only for the duration of the ``with`` block.

    Every host in *hosts* (empty/``None`` entries are ignored) is forced to IPv4 by
    patching :func:`socket.getaddrinfo`; any other host is resolved by the original
    function unchanged. The original resolver is always restored on exit, including on
    error. If no usable host is given the manager is a no-op (IPv6 is left untouched).
    """
    targets = frozenset(host for host in hosts if host)
    if not targets:
        yield
        return

    original = socket.getaddrinfo

    def _ipv4_only(
        host: str | bytes | None,
        port: str | bytes | int | None,
        family: int = 0,
        type: int = 0,  # noqa: A002 — matches socket.getaddrinfo's parameter name (kwarg compat)
        proto: int = 0,
        flags: int = 0,
    ) -> _AddrInfo:
        if isinstance(host, str) and host in targets:
            family = socket.AF_INET
        return original(host, port, family, type, proto, flags)

    socket.getaddrinfo = _ipv4_only
    try:
        yield
    finally:
        socket.getaddrinfo = original
