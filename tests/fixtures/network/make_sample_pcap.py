"""Generate ``sample.pcap`` — a tiny, self-contained capture for the network module.

Standard-library only (no scapy), so the fixture is reproducible without extra
dependencies. It contains two exchanges between 10.0.0.5 and the outside:

1. A DNS A-query for ``example.com`` and its response (answer ``93.184.216.34``)
   over UDP/53 to 8.8.8.8 — real Zeek emits conn.log + dns.log (IP/Domain
   entities and a RESOLVED_TO edge).
2. A full TCP/80 HTTP exchange to 93.184.216.34: handshake, ``GET /malware.bin``,
   a 200 response whose body is :data:`FILE_CONTENT`, then teardown — real Zeek
   emits http.log (a URL + its host) and, with file hashing enabled, files.log
   with the body's SHA-256 (which equals ``sha256(FILE_CONTENT)``).

Checksums are left zero: the module runs Zeek with ``-C`` and Suricata with
``-k none``, both of which ignore capture checksums. TCP sequence/ack numbers are
correct so Zeek can reassemble the stream.

Run: ``python tests/fixtures/network/make_sample_pcap.py`` (rewrites sample.pcap).
"""

from __future__ import annotations

import struct
from pathlib import Path

_DST_MAC = bytes.fromhex("525400123456")
_SRC_MAC = bytes.fromhex("525400654321")
_ETHERTYPE_IPV4 = 0x0800
_CLIENT_IP = bytes((10, 0, 0, 5))
_DNS_SERVER_IP = bytes((8, 8, 8, 8))
_WEB_SERVER_IP = bytes((93, 184, 216, 34))  # example.com
_ANSWER_IP = "93.184.216.34"

# The known file served over HTTP. The integration test asserts the emitted
# FileHash entity equals sha256(FILE_CONTENT).
FILE_CONTENT = b"MZ\x90\x00QAIF-NETWORK-TEST-SAMPLE-PAYLOAD-v1\n"

# TCP flags.
_FIN, _SYN, _PSH, _ACK = 0x01, 0x02, 0x08, 0x10


def _dns_name(name: str) -> bytes:
    out = bytearray()
    for label in name.split("."):
        out.append(len(label))
        out.extend(label.encode("ascii"))
    out.append(0)
    return bytes(out)


def _dns_query(txn_id: int, name: str) -> bytes:
    header = struct.pack("!HHHHHH", txn_id, 0x0100, 1, 0, 0, 0)  # RD=1, 1 question
    question = _dns_name(name) + struct.pack("!HH", 1, 1)  # type A, class IN
    return header + question


def _dns_response(txn_id: int, name: str, answer_ip: str) -> bytes:
    header = struct.pack("!HHHHHH", txn_id, 0x8180, 1, 1, 0, 0)  # QR=1, 1 q, 1 ans
    question = _dns_name(name) + struct.pack("!HH", 1, 1)
    rdata = bytes(int(o) for o in answer_ip.split("."))
    answer = struct.pack("!HHHIH", 0xC00C, 1, 1, 300, 4) + rdata  # name ptr, A, IN, ttl, len
    return header + question + answer


def _udp(src_port: int, dst_port: int, payload: bytes) -> bytes:
    return struct.pack("!HHHH", src_port, dst_port, 8 + len(payload), 0) + payload


def _tcp(
    src_port: int, dst_port: int, seq: int, ack: int, flags: int, payload: bytes = b""
) -> bytes:
    # data offset 5 (20-byte header, no options); window 65535; checksum 0 (Zeek -C).
    header = struct.pack("!HHIIBBHHH", src_port, dst_port, seq, ack, 5 << 4, flags, 65535, 0, 0)
    return header + payload


def _ipv4(ident: int, proto: int, src: bytes, dst: bytes, payload: bytes) -> bytes:
    total = 20 + len(payload)
    return struct.pack("!BBHHHBBH", 0x45, 0, total, ident, 0, 64, proto, 0) + src + dst + payload


def _ethernet(payload: bytes) -> bytes:
    return _DST_MAC + _SRC_MAC + struct.pack("!H", _ETHERTYPE_IPV4) + payload


def _packet_record(ts_usec: int, frame: bytes) -> bytes:
    return struct.pack("<IIII", 1591360399, ts_usec, len(frame), len(frame)) + frame


def _dns_frames() -> list[tuple[int, bytes]]:
    query = _ethernet(
        _ipv4(1, 17, _CLIENT_IP, _DNS_SERVER_IP, _udp(40000, 53, _dns_query(0x1234, "example.com")))
    )
    response = _ethernet(
        _ipv4(
            2,
            17,
            _DNS_SERVER_IP,
            _CLIENT_IP,
            _udp(53, 40000, _dns_response(0x1234, "example.com", _ANSWER_IP)),
        )
    )
    return [(10000, query), (60000, response)]


def _http_frames() -> list[tuple[int, bytes]]:
    """A complete client<->server TCP/HTTP file download (handshake -> GET -> 200 -> FIN)."""
    cport, sport = 40002, 80
    request = (
        b"GET /malware.bin HTTP/1.1\r\n"
        b"Host: example.com\r\n"
        b"User-Agent: qaif-test/1.0\r\n"
        b"Accept: */*\r\n\r\n"
    )
    response = (
        b"HTTP/1.1 200 OK\r\n"
        b"Server: qaif-test\r\n"
        b"Content-Type: application/octet-stream\r\n"
        b"Content-Length: " + str(len(FILE_CONTENT)).encode() + b"\r\n"
        b"Connection: close\r\n\r\n" + FILE_CONTENT
    )
    c_isn, s_isn = 1000, 5000
    req_len, resp_len = len(request), len(response)

    def client(ident: int, seq: int, ack: int, flags: int, payload: bytes = b"") -> bytes:
        return _ethernet(
            _ipv4(
                ident, 6, _CLIENT_IP, _WEB_SERVER_IP, _tcp(cport, sport, seq, ack, flags, payload)
            )
        )

    def server(ident: int, seq: int, ack: int, flags: int, payload: bytes = b"") -> bytes:
        return _ethernet(
            _ipv4(
                ident, 6, _WEB_SERVER_IP, _CLIENT_IP, _tcp(sport, cport, seq, ack, flags, payload)
            )
        )

    c_after_req = c_isn + 1 + req_len
    s_after_resp = s_isn + 1 + resp_len
    return [
        (100000, client(10, c_isn, 0, _SYN)),
        (110000, server(11, s_isn, c_isn + 1, _SYN | _ACK)),
        (120000, client(12, c_isn + 1, s_isn + 1, _ACK)),
        (130000, client(13, c_isn + 1, s_isn + 1, _PSH | _ACK, request)),
        (140000, server(14, s_isn + 1, c_after_req, _ACK)),
        (150000, server(15, s_isn + 1, c_after_req, _PSH | _ACK, response)),
        (160000, client(16, c_after_req, s_after_resp, _ACK)),
        (170000, server(17, s_after_resp, c_after_req, _FIN | _ACK)),
        (180000, client(18, c_after_req, s_after_resp + 1, _FIN | _ACK)),
        (190000, server(19, s_after_resp + 1, c_after_req + 1, _ACK)),
    ]


def build_pcap() -> bytes:
    global_header = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)  # LINKTYPE_ETHERNET
    frames = _dns_frames() + _http_frames()
    body = b"".join(_packet_record(ts, frame) for ts, frame in frames)
    return global_header + body


def main() -> None:
    out = Path(__file__).with_name("sample.pcap")
    out.write_bytes(build_pcap())
    print(f"wrote {out} ({out.stat().st_size} bytes)")  # noqa: T201 (fixture generator CLI)


if __name__ == "__main__":
    main()
