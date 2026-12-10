#!/usr/bin/env python3
"""Steady TLS connection load with a config change and a graceful reload in the middle (experiment 6).

Runs inside the gateway's network and PID namespaces, so one clock timestamps the connections, the config write and
the reload signal (sent to PID 1, the gateway's master process). Each connection is one `openssl s_client`; the group
is read from the client's own `Negotiated TLS1.3 group:` line.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import signal
import subprocess
import threading
import time


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--duration", type=float, default=14.0)
    ap.add_argument("--change-at", type=float, default=5.0)
    ap.add_argument("--signal", choices=["HUP", "USR2"], required=True)
    ap.add_argument("--live-config", required=True)
    ap.add_argument("--new-config", required=True)
    ap.add_argument("--threads", type=int, default=2)
    ap.add_argument("--groups", default="X25519MLKEM768:X25519")
    ap.add_argument("--out", required=True)
    args = ap.parse_args()
    results: list[dict[str, object]] = []
    lock = threading.Lock()
    t0 = time.time()
    stop = t0 + args.duration

    def worker() -> None:
        cmd = ["openssl", "s_client", "-connect", "127.0.0.1:8443", "-servername", "app.test", "-groups",
               args.groups, "-min_protocol", "TLSv1.3"]
        while time.time() < stop:
            start = time.time()
            try:
                p = subprocess.run(cmd, capture_output=True, text=True, timeout=10, stdin=subprocess.DEVNULL)
                text = p.stdout + p.stderr
                # s_client prints "Negotiated TLS1.3 group:" for the hybrid groups and "Peer Temp Key: X25519, 253 bits"
                # for X25519, so read either.
                m = re.search(r"Negotiated TLS1\.3 group:\s*(\S+)", text) or re.search(r"Peer Temp Key:\s*([^,\s]+)", text)
                row: dict[str, object] = {"t": start, "dt": round(time.time() - start, 4), "group": m.group(1) if m else None,
                                          "rc": p.returncode}
                if not m:
                    connected = "CONNECTED(" in text and "Protocol  : TLSv1.3" in text
                    row["error"] = "connected, but no group line" if connected else next(
                        (ln for ln in text.splitlines() if "error" in ln.lower() or "refused" in ln.lower()), text[-200:]
                    )
            except subprocess.TimeoutExpired:
                row = {"t": start, "dt": 10.0, "group": None, "rc": None, "error": "timeout"}
            with lock:
                results.append(row)

    threads = [threading.Thread(target=worker) for _ in range(args.threads)]
    for t in threads:
        t.start()
    time.sleep(max(0.0, t0 + args.change_at - time.time()))
    master = open("/proc/1/cmdline", "rb").read().replace(b"\0", b" ").decode().strip()
    with open(args.new_config) as src:
        new_text = src.read()
    t_write = time.time()
    with open(args.live_config, "w") as dst:  # in place, so the container's bind mount sees the same inode
        dst.write(new_text)
    t_signal = time.time()
    os.kill(1, getattr(signal, f"SIG{args.signal}"))
    for t in threads:
        t.join()
    events = {"t0": t0, "t_config_written": t_write, "t_signal_sent": t_signal, "signal": args.signal,
              "pid1_cmdline": master, "stop": stop}
    with open(args.out, "w") as f:
        f.write(json.dumps({"event": events}) + "\n")
        for r in sorted(results, key=lambda r: r["t"]):  # type: ignore[arg-type, return-value]
            f.write(json.dumps(r) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
