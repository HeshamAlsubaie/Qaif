"""Parse Zeek JSON logs into typed records.

The module runs Zeek with ``LogAscii::use_json=T``, so each log is newline-
delimited JSON and ``ts`` is an **epoch float** (Zeek's native form) — never a
display-formatted string. These parsers read that form; timestamp conversion to
UTC (R8) happens in the module when records become entities.

A malformed log line is a hard error (``json.loads`` raises): a forensic log that
does not parse is not silently skipped. Records missing the fields that make them
meaningful (a connection with no endpoints, a DNS record with no query) are
dropped — they carry no indicator.
"""

from __future__ import annotations

import json
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any


def read_json_log(path: Path) -> list[dict[str, Any]]:
    """Read a Zeek JSON log into a list of records (raises on a malformed line)."""
    records: list[dict[str, Any]] = []
    with path.open("r", encoding="utf-8") as handle:
        for line in handle:
            stripped = line.strip()
            if stripped:
                records.append(json.loads(stripped))
    return records


def _iter(path: Path) -> Iterator[dict[str, Any]]:
    yield from read_json_log(path)


@dataclass(frozen=True)
class ConnRecord:
    ts: float
    orig_h: str
    resp_h: str
    uid: str | None
    proto: str | None


@dataclass(frozen=True)
class DnsRecord:
    ts: float
    query: str
    answers: tuple[str, ...]
    orig_h: str | None


@dataclass(frozen=True)
class HttpRecord:
    ts: float
    host: str
    uri: str
    method: str | None


@dataclass(frozen=True)
class SslRecord:
    ts: float
    server_name: str


@dataclass(frozen=True)
class FileRecord:
    ts: float
    md5: str | None
    sha1: str | None
    sha256: str | None
    mime_type: str | None


def parse_conn_log(path: Path) -> list[ConnRecord]:
    """Endpoints of each connection. Requires ts and both host addresses."""
    out: list[ConnRecord] = []
    for record in _iter(path):
        ts, orig, resp = record.get("ts"), record.get("id.orig_h"), record.get("id.resp_h")
        if isinstance(ts, int | float) and isinstance(orig, str) and isinstance(resp, str):
            out.append(
                ConnRecord(
                    ts=float(ts),
                    orig_h=orig,
                    resp_h=resp,
                    uid=record.get("uid"),
                    proto=record.get("proto"),
                )
            )
    return out


def parse_dns_log(path: Path) -> list[DnsRecord]:
    """Queries and their answers. Requires ts and a non-empty query."""
    out: list[DnsRecord] = []
    for record in _iter(path):
        ts, query = record.get("ts"), record.get("query")
        if isinstance(ts, int | float) and isinstance(query, str) and query:
            answers = record.get("answers") or []
            out.append(
                DnsRecord(
                    ts=float(ts),
                    query=query,
                    answers=tuple(a for a in answers if isinstance(a, str)),
                    orig_h=record.get("id.orig_h"),
                )
            )
    return out


def parse_http_log(path: Path) -> list[HttpRecord]:
    """HTTP requests. Requires ts, host, and uri to build a URL."""
    out: list[HttpRecord] = []
    for record in _iter(path):
        ts, host, uri = record.get("ts"), record.get("host"), record.get("uri")
        if isinstance(ts, int | float) and isinstance(host, str) and isinstance(uri, str):
            out.append(HttpRecord(ts=float(ts), host=host, uri=uri, method=record.get("method")))
    return out


def parse_ssl_log(path: Path) -> list[SslRecord]:
    """TLS handshakes. Requires ts and a server_name (SNI)."""
    out: list[SslRecord] = []
    for record in _iter(path):
        ts, server_name = record.get("ts"), record.get("server_name")
        if isinstance(ts, int | float) and isinstance(server_name, str) and server_name:
            out.append(SslRecord(ts=float(ts), server_name=server_name))
    return out


def parse_files_log(path: Path) -> list[FileRecord]:
    """Transferred files. Requires ts and at least one hash."""
    out: list[FileRecord] = []
    for record in _iter(path):
        ts = record.get("ts")
        md5, sha1, sha256 = record.get("md5"), record.get("sha1"), record.get("sha256")
        if isinstance(ts, int | float) and (md5 or sha1 or sha256):
            out.append(
                FileRecord(
                    ts=float(ts),
                    md5=md5 if isinstance(md5, str) else None,
                    sha1=sha1 if isinstance(sha1, str) else None,
                    sha256=sha256 if isinstance(sha256, str) else None,
                    mime_type=record.get("mime_type"),
                )
            )
    return out
