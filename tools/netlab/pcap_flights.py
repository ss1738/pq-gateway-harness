#!/usr/bin/env python3
"""Read a classic .pcap and report, per TCP connection, how the first client TLS record was segmented.

stdlib only. For every connection with client payload it lists the sizes of the client data segments before the
server's first data, the TLS record type and length at the start of that data, and how many segments carried the
first record. It reports what is in the file; it does not decode anything else.
"""

from __future__ import annotations

import json
import struct
import sys
from pathlib import Path
from typing import Any

ETH, SLL, SLL2, NULL, RAW = 1, 113, 276, 0, 101


def packets(data: bytes) -> Any:
    magic = data[:4]
    endian = "<" if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1") else ">"
    if magic not in (b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4", b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d"):
        raise ValueError("not a classic pcap file (pcapng is not read)")
    nano = magic in (b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d")
    link = struct.unpack(endian + "I", data[20:24])[0]
    pos = 24
    while pos + 16 <= len(data):
        sec, frac, caplen, _ = struct.unpack(endian + "IIII", data[pos : pos + 16])
        yield link, sec + frac / (1e9 if nano else 1e6), data[pos + 16 : pos + 16 + caplen]
        pos += 16 + caplen


def tcp_payload(link: int, frame: bytes) -> tuple[tuple[str, int, str, int], dict[str, Any], bytes] | None:
    if link == ETH:
        ethertype, off = struct.unpack(">H", frame[12:14])[0], 14
    elif link == SLL:
        ethertype, off = struct.unpack(">H", frame[14:16])[0], 16
    elif link == SLL2:
        ethertype, off = struct.unpack(">H", frame[0:2])[0], 20
    elif link in (NULL, RAW):
        ethertype, off = 0x0800, 4 if link == NULL else 0
    else:
        return None
    if ethertype != 0x0800 or len(frame) < off + 20:
        return None
    ihl = (frame[off] & 0x0F) * 4
    if frame[off + 9] != 6:
        return None
    src = ".".join(str(b) for b in frame[off + 12 : off + 16])
    dst = ".".join(str(b) for b in frame[off + 16 : off + 20])
    total = struct.unpack(">H", frame[off + 2 : off + 4])[0]
    tcp = off + ihl
    sport, dport, seq = struct.unpack(">HHI", frame[tcp : tcp + 8])
    doff = (frame[tcp + 12] >> 4) * 4
    flags = frame[tcp + 13]
    payload = frame[tcp + doff : off + total]
    mss = None
    if flags & 0x02:  # SYN: look for the MSS option
        opts, i = frame[tcp + 20 : tcp + doff], 0
        while i < len(opts):
            kind = opts[i]
            if kind == 0:
                break
            if kind == 1:
                i += 1
                continue
            ln = opts[i + 1] if i + 1 < len(opts) else 0
            if kind == 2 and ln == 4:
                mss = struct.unpack(">H", opts[i + 2 : i + 4])[0]
            i += max(ln, 2)
    return (src, sport, dst, dport), {"seq": seq, "flags": flags, "mss": mss}, payload


def flights(path: Path) -> list[dict[str, Any]]:
    conns: dict[tuple[str, int, str, int], dict[str, Any]] = {}
    for link, ts, frame in packets(path.read_bytes()):
        parsed = tcp_payload(link, frame)
        if parsed is None:
            continue
        (src, sport, dst, dport), meta, payload = parsed
        # the client is whoever sent the SYN without ACK
        key = (src, sport, dst, dport)
        rev = (dst, dport, src, sport)
        if meta["flags"] & 0x02 and not meta["flags"] & 0x10:
            conns[key] = {"client": f"{src}:{sport}", "server": f"{dst}:{dport}", "client_syn_mss": meta["mss"],
                          "server_synack_mss": None, "client_segments": [], "server_first_data_t": None,
                          "t0": ts, "first_record": None, "_head": b"", "first_record_bytes_seen": 0}
            continue
        if meta["flags"] & 0x02 and meta["flags"] & 0x10 and rev in conns:
            conns[rev]["server_synack_mss"] = meta["mss"]
            continue
        if not payload:
            continue
        if key in conns:
            c = conns[key]
            if c["server_first_data_t"] is None:
                c["client_segments"].append({"bytes": len(payload), "t_ms": round((ts - c["t0"]) * 1000, 3)})
                c["first_record_bytes_seen"] += len(payload)
                if c["first_record"] is None:
                    c["_head"] += payload[: 6 - len(c["_head"])]  # the header may itself span segments
                    head = c["_head"]
                    if len(head) >= 6:
                        c["first_record"] = {
                            "content_type": head[0],
                            "handshake_type": head[5],
                            "record_length": struct.unpack(">H", head[3:5])[0],
                        }
        elif rev in conns and conns[rev]["server_first_data_t"] is None:
            conns[rev]["server_first_data_t"] = ts
    out = []
    for c in conns.values():
        rec = c["first_record"]
        need = rec["record_length"] + 5 if rec else None
        carrying, total = 0, 0
        for seg in c["client_segments"]:
            if need is not None and total >= need:
                break
            total += seg["bytes"]
            carrying += 1
        c["first_record_wire_bytes"] = need
        c["segments_carrying_first_record"] = carrying if need else None
        c["is_client_hello"] = bool(rec and rec["content_type"] == 22 and rec["handshake_type"] == 1)
        c["first_record_complete_in_capture"] = bool(need and c["first_record_bytes_seen"] >= need)
        c.pop("_head")
        c.pop("server_first_data_t")
        c.pop("t0")
        out.append(c)
    return out


if __name__ == "__main__":
    print(json.dumps(flights(Path(sys.argv[1])), indent=2))
