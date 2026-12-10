#!/usr/bin/env python3
"""Decode the first TLS ClientHello found in a classic .pcap (stdlib only): sizes, groups, key shares, extension order.

Reports what the bytes say. GREASE values (0x?a?a) are flagged, not removed, so a browser's randomised entries stay visible.
"""

from __future__ import annotations

import json
import struct
import sys
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))
from pcap_flights import packets, tcp_payload  # noqa: E402

GROUPS = {
    0x0017: "secp256r1", 0x0018: "secp384r1", 0x0019: "secp521r1", 0x001D: "X25519", 0x001E: "X448",
    0x0100: "ffdhe2048", 0x0101: "ffdhe3072", 0x11EB: "SecP256r1MLKEM768", 0x11EC: "X25519MLKEM768",
    0x11ED: "SecP384r1MLKEM1024", 0x0200: "MLKEM512", 0x0201: "MLKEM768", 0x0202: "MLKEM1024",
    0x6399: "X25519Kyber768Draft00",
}
EXTS = {
    0: "server_name", 5: "status_request", 10: "supported_groups", 11: "ec_point_formats", 13: "signature_algorithms",
    16: "alpn", 18: "signed_certificate_timestamp", 21: "padding", 23: "extended_master_secret", 27: "compress_certificate",
    35: "session_ticket", 43: "supported_versions", 45: "psk_key_exchange_modes", 49: "post_handshake_auth",
    50: "signature_algorithms_cert", 51: "key_share", 65037: "encrypted_client_hello", 65281: "renegotiation_info",
    17613: "application_settings", 17513: "application_settings_new",
}


def is_grease(v: int) -> bool:
    return (v & 0x0F0F) == 0x0A0A and (v >> 8) == (v & 0xFF)


def name(table: dict[int, str], v: int) -> str:
    return f"GREASE(0x{v:04x})" if is_grease(v) else table.get(v, f"0x{v:04x}")


def decode(record: bytes) -> dict[str, Any]:
    """`record` starts at the TLS record header and holds the whole ClientHello record."""
    rec_len = struct.unpack(">H", record[3:5])[0]
    body = record[5 : 5 + rec_len]
    hs_len = int.from_bytes(body[1:4], "big")
    p = 4 + 2 + 32
    sid = body[p]
    p += 1 + sid
    cs_len = struct.unpack(">H", body[p : p + 2])[0]
    suites = [struct.unpack(">H", body[p + 2 + i : p + 4 + i])[0] for i in range(0, cs_len, 2)]
    p += 2 + cs_len
    p += 1 + body[p]  # compression methods
    ext_total = struct.unpack(">H", body[p : p + 2])[0]
    p += 2
    end = p + ext_total
    exts: list[dict[str, Any]] = []
    groups: list[str] = []
    shares: list[dict[str, Any]] = []
    versions: list[int] = []
    while p < end:
        etype, elen = struct.unpack(">HH", body[p : p + 4])
        data = body[p + 4 : p + 4 + elen]
        exts.append({"type": name(EXTS, etype), "code": etype, "length": elen})
        if etype == 10:
            n = struct.unpack(">H", data[:2])[0]
            groups = [name(GROUPS, struct.unpack(">H", data[2 + i : 4 + i])[0]) for i in range(0, n, 2)]
        elif etype == 51:
            q, total = 2, struct.unpack(">H", data[:2])[0]
            while q < 2 + total:
                g, klen = struct.unpack(">HH", data[q : q + 4])
                shares.append({"group": name(GROUPS, g), "key_exchange_bytes": klen})
                q += 4 + klen
        elif etype == 43:
            versions = [struct.unpack(">H", data[1 + i : 3 + i])[0] for i in range(0, data[0], 2)]
        p += 4 + elen
    padding = next((e["length"] for e in exts if e["code"] == 21), 0)
    return {
        "record_wire_bytes": 5 + rec_len, "handshake_length": hs_len, "cipher_suites": len(suites),
        "extensions_in_order": [e["type"] for e in exts], "extension_lengths": {e["type"]: e["length"] for e in exts},
        "supported_groups": groups, "key_shares": shares,
        "supported_versions": [f"0x{v:04x}" if not is_grease(v) else f"GREASE(0x{v:04x})" for v in versions],
        "padding_extension_bytes": padding,
        "has_grease": any("GREASE" in x for x in groups + [s["group"] for s in shares] + [e["type"] for e in exts]),
    }


def first_client_hello(pcap: Path, dst_port: int | None = None) -> dict[str, Any] | None:
    streams: dict[tuple[str, int, str, int], bytearray] = {}
    for link, _, frame in packets(pcap.read_bytes()):
        parsed = tcp_payload(link, frame)
        if not parsed:
            continue
        key, _, payload = parsed
        if not payload or (dst_port is not None and key[3] != dst_port):
            continue
        buf = streams.setdefault(key, bytearray())
        buf += payload
        if len(buf) >= 6 and buf[0] == 0x16 and buf[5] == 1:
            need = 5 + struct.unpack(">H", bytes(buf[3:5]))[0]
            if len(buf) >= need:
                return {"client": f"{key[0]}:{key[1]}", **decode(bytes(buf[:need]))}
    return None


def all_client_hellos(pcap: Path, dst_port: int | None = None) -> list[dict[str, Any]]:
    """Every connection's first ClientHello, in capture order."""
    streams: dict[tuple[str, int, str, int], bytearray] = {}
    done: set[tuple[str, int, str, int]] = set()
    found: list[dict[str, Any]] = []
    for link, _, frame in packets(pcap.read_bytes()):
        parsed = tcp_payload(link, frame)
        if not parsed:
            continue
        key, _, payload = parsed
        if not payload or key in done or (dst_port is not None and key[3] != dst_port):
            continue
        buf = streams.setdefault(key, bytearray())
        buf += payload
        if len(buf) >= 6 and buf[0] == 0x16 and buf[5] == 1:
            need = 5 + struct.unpack(">H", bytes(buf[3:5]))[0]
            if len(buf) >= need:
                done.add(key)
                found.append({"client": f"{key[0]}:{key[1]}", **decode(bytes(buf[:need]))})
    return found


if __name__ == "__main__":
    print(json.dumps(first_client_hello(Path(sys.argv[1]), int(sys.argv[2]) if len(sys.argv) > 2 else None), indent=2))
