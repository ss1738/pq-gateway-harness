#!/usr/bin/env python3
"""Send recorded ClientHello bytes to 127.0.0.1:PORT and decode the server's first flight (stdlib only).

usage: replay.py PORT HELLO.bin   Prints one JSON object. The handshake is NOT completed (the client's key
material is not available), so this reports only what the server chose in its first message."""

import json
import socket
import struct
import sys
import time

HRR_RANDOM = bytes.fromhex("cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c")
GROUPS = {0x11EC: "X25519MLKEM768", 0x11EB: "SecP256r1MLKEM768", 0x11ED: "SecP384r1MLKEM1024", 0x001D: "X25519",
          0x0017: "secp256r1", 0x0018: "secp384r1", 0x0019: "secp521r1", 0x0202: "MLKEM1024"}


def parse_server_hello(rec: bytes) -> dict:
    body = rec[5:]
    p = 4 + 2
    random = body[p:p + 32]
    p += 32
    p += 1 + body[p]
    suite = struct.unpack(">H", body[p:p + 2])[0]
    p += 3
    ext_total = struct.unpack(">H", body[p:p + 2])[0]
    p += 2
    end = p + ext_total
    out = {"hello_retry_request": random == HRR_RANDOM, "cipher_suite": f"0x{suite:04x}", "group": None, "selected_version": None}
    while p < end:
        t, ln = struct.unpack(">HH", body[p:p + 4])
        data = body[p + 4:p + 4 + ln]
        if t == 51 and data:
            g = struct.unpack(">H", data[:2])[0]
            out["group"] = GROUPS.get(g, f"0x{g:04x}")
        if t == 43 and len(data) == 2:
            out["selected_version"] = f"0x{struct.unpack('>H', data)[0]:04x}"
        p += 4 + ln
    return out


def main() -> int:
    port, path = int(sys.argv[1]), sys.argv[2]
    hello = open(path, "rb").read()
    s = socket.create_connection(("127.0.0.1", port), timeout=4)
    s.sendall(hello)
    buf = b""
    end = time.time() + 3
    while time.time() < end and len(buf) < 5 + 4096:
        try:
            chunk = s.recv(65536)
        except socket.timeout:
            break
        if not chunk:
            break
        buf += chunk
        if len(buf) >= 5 and len(buf) >= 5 + struct.unpack(">H", buf[3:5])[0]:
            break
    result: dict = {"bytes_sent": len(hello), "bytes_received": len(buf)}
    if len(buf) >= 5 and buf[0] == 0x16 and buf[5] == 2:
        result["first_message"] = "ServerHello"
        result.update(parse_server_hello(buf[:5 + struct.unpack(">H", buf[3:5])[0]]))
    elif len(buf) >= 7 and buf[0] == 0x15:
        result["first_message"] = "alert"
        result["alert"] = {"level": buf[5], "description": buf[6]}
    else:
        result["first_message"] = "none" if not buf else f"unrecognised record type 0x{buf[0]:02x}"
    print(json.dumps(result))
    return 0


if __name__ == "__main__":
    sys.exit(main())
