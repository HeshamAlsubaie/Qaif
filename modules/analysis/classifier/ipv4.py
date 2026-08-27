"""An IPv4-pinned URL opener for the reputation sources.

``mb-api.abuse.ch`` (MalwareBazaar) and ``www.virustotal.com`` (VirusTotal) publish
AAAA records whose IPv6 endpoints time out from some networks — the TLS handshake
hangs until the socket timeout fires — while their IPv4 endpoints respond normally
(an unauthenticated IPv4 request returns HTTP 401, the expected challenge). Both
classifier backends therefore resolve to **IPv4 only**, pinning ``AF_INET`` at the
socket layer so a broken IPv6 path never stalls a lookup (docs/ENVIRONMENT.md §14).

This is scoped to the classifier's HTTP clients: the opener built here is injected
into the classifier's :class:`~modules.analysis.crypto.http.JsonHttpClient` instances
only. No other module's networking is affected, and TLS certificate verification is
unchanged (the default SSL context is used — only address-family selection differs).
"""

from __future__ import annotations

import http.client
import socket
import urllib.request

_Address = tuple[str, int]


def _ipv4_create_connection(
    address: _Address,
    timeout: float | None = None,
    source_address: _Address | None = None,
) -> socket.socket:
    """Open a TCP connection to *address*, resolving to IPv4 (``AF_INET``) only.

    A drop-in for :func:`socket.create_connection` restricted to A records: the stdlib
    version tries every address family ``getaddrinfo`` returns (AAAA first on many
    systems), which is exactly the IPv6 path that hangs here. Assumes *timeout* is a
    real number or ``None``; the ``http.client`` global-default-timeout sentinel is
    treated as "no explicit timeout" so it is never passed to ``settimeout``.
    """
    host, port = address
    settimeout = timeout if isinstance(timeout, (int, float)) else None
    last_error: OSError | None = None
    for family, socktype, proto, _canonname, sockaddr in socket.getaddrinfo(
        host, port, socket.AF_INET, socket.SOCK_STREAM
    ):
        sock: socket.socket | None = None
        try:
            sock = socket.socket(family, socktype, proto)
            if settimeout is not None:
                sock.settimeout(settimeout)
            if source_address is not None:
                sock.bind(source_address)
            sock.connect(sockaddr)
            return sock
        except OSError as exc:
            last_error = exc
            if sock is not None:
                sock.close()
    if last_error is not None:
        raise last_error
    raise OSError(f"getaddrinfo returned no IPv4 address for {host!r}")


class _IPv4HTTPConnection(http.client.HTTPConnection):
    """An ``HTTPConnection`` whose socket is opened over IPv4 only."""

    def connect(self) -> None:
        # HTTPConnection.connect() opens the socket via self._create_connection(...); swapping
        # it for the IPv4-only variant before delegating pins AF_INET without reimplementing
        # connect() (and, for HTTPS, without touching TLS wrapping).
        self._create_connection = _ipv4_create_connection
        super().connect()


class _IPv4HTTPSConnection(http.client.HTTPSConnection):
    """An ``HTTPSConnection`` whose socket is opened over IPv4 only (TLS unchanged)."""

    def connect(self) -> None:  # pragma: no cover - exercised live (real TLS handshake)
        self._create_connection = _ipv4_create_connection
        super().connect()


class _IPv4HTTPHandler(urllib.request.HTTPHandler):
    def http_open(  # pragma: no cover - exercised live (real socket open)
        self, req: urllib.request.Request
    ) -> http.client.HTTPResponse:
        return self.do_open(_IPv4HTTPConnection, req)


class _IPv4HTTPSHandler(urllib.request.HTTPSHandler):
    def https_open(  # pragma: no cover - exercised live (real TLS socket open)
        self, req: urllib.request.Request
    ) -> http.client.HTTPResponse:
        # Only the connection class (IPv4-pinned) differs from the stock HTTPSHandler; a
        # context=None connection builds the default verifying SSL context, so certificate
        # verification is unchanged.
        return self.do_open(_IPv4HTTPSConnection, req)


def ipv4_opener() -> urllib.request.OpenerDirector:
    """Build a URL opener that resolves every request to IPv4 (``AF_INET``) only.

    The IPv4-pinned HTTP/HTTPS handlers subclass the stock ones, so
    :func:`urllib.request.build_opener` installs them in place of the defaults. TLS
    verification is the stock default context — this changes address-family selection,
    nothing else.
    """
    return urllib.request.build_opener(_IPv4HTTPHandler(), _IPv4HTTPSHandler())
