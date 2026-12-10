#!/usr/bin/env python3
"""A TCP proxy that decides how the client's first TLS record reaches the server (experiment 5).

Runs inside the gateway's network namespace. It reads the whole first TLS record from the client, then:

  passthrough   forwards it in one write (control: is the proxy itself harmless?)
  split         forwards it in pieces cut at --split offsets, TCP_NODELAY, --delay-ms between pieces
  first-only    forwards only the first piece and then discards everything the client sends: a stand-in for a box
                that cannot reassemble a split ClientHello. This SIMULATES a failure; it measures nothing about
                any real device.

Everything after the first record is relayed unchanged in both directions. Events are appended to --log as JSON lines.
"""

from __future__ import annotations

import argparse
import json
import socket
import sys
import threading
import time

LOG = None


def log(**event: object) -> None:
    event["t"] = round(time.time(), 6)
    if LOG:
        LOG.write(json.dumps(event) + "\n")
        LOG.flush()


def read_record(conn: socket.socket) -> bytes:
    buf = b""
    while len(buf) < 5:
        chunk = conn.recv(65536)
        if not chunk:
            return buf
        buf += chunk
    need = 5 + int.from_bytes(buf[3:5], "big")
    while len(buf) < need:
        chunk = conn.recv(65536)
        if not chunk:
            break
        buf += chunk
    return buf


def pump(src: socket.socket, dst: socket.socket, tag: str, discard: bool = False) -> None:
    try:
        while True:
            data = src.recv(65536)
            if not data:
                break
            if discard:
                log(event="discarded", direction=tag, bytes=len(data))
                continue
            dst.sendall(data)
    except OSError:
        pass
    finally:
        try:
            dst.shutdown(socket.SHUT_WR)
        except OSError:
            pass


def handle(client: socket.socket, target: tuple[str, int], mode: str, cuts: list[int], delay: float) -> None:
    server = socket.create_connection(target)
    for s in (client, server):
        s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    first = read_record(client)
    log(event="first-record", bytes=len(first), record_type=first[0] if first else None)
    pieces = [first]
    if mode in ("split", "first-only") and cuts:
        bounds = [0, *[c for c in cuts if 0 < c < len(first)], len(first)]
        pieces = [first[a:b] for a, b in zip(bounds, bounds[1:], strict=False)]
    for i, piece in enumerate(pieces):
        server.sendall(piece)
        log(event="sent-piece", index=i, bytes=len(piece))
        if mode == "first-only":
            break
        if i + 1 < len(pieces):
            time.sleep(delay)
    discard = mode == "first-only"
    t1 = threading.Thread(target=pump, args=(client, server, "client->server", discard), daemon=True)
    t2 = threading.Thread(target=pump, args=(server, client, "server->client"), daemon=True)
    t1.start()
    t2.start()
    t1.join()
    t2.join(timeout=2)
    client.close()
    server.close()


def main() -> int:
    global LOG
    ap = argparse.ArgumentParser()
    ap.add_argument("--listen", type=int, required=True)
    ap.add_argument("--target", default="127.0.0.1:8443")
    ap.add_argument("--mode", choices=["passthrough", "split", "first-only"], default="passthrough")
    ap.add_argument("--split", default="", help="comma-separated byte offsets inside the first TLS record")
    ap.add_argument("--delay-ms", type=float, default=100.0)
    ap.add_argument("--log", default="")
    args = ap.parse_args()
    LOG = open(args.log, "a") if args.log else None
    host, port = args.target.rsplit(":", 1)
    cuts = [int(x) for x in args.split.split(",") if x]
    listener = socket.socket()
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("127.0.0.1", args.listen))
    listener.listen(8)
    log(event="ready", mode=args.mode, cuts=cuts, delay_ms=args.delay_ms)
    while True:
        conn, _ = listener.accept()
        threading.Thread(
            target=handle, args=(conn, (host, int(port)), args.mode, cuts, args.delay_ms / 1000), daemon=True
        ).start()


if __name__ == "__main__":
    sys.exit(main())
