#!/usr/bin/env python3
"""Experiments 5 to 8 (network-path realism). Raw output goes to docs/experiments/evidence/exp5..exp8.

    .venv/bin/python3 tools/run_network_experiments.py exp5|exp6|exp7|exp8

Gateways run with --network none. A helper container (pqexp-netlab:1, built from docs/experiments/build/Dockerfile.netlab)
joins the gateway's network namespace and runs tcpdump, the segmenting proxy and the client there. Nothing here
writes a conclusion; docs/experiments/*.md is written from the saved output.
"""

from __future__ import annotations

import json
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parent / "netlab"))
import run_experiments as R  # noqa: E402
from pcap_flights import flights  # noqa: E402

EV = R.EVIDENCE
NETLAB = "pqexp-netlab:1"
TOOLS = Path(__file__).resolve().parent / "netlab"
CLIENT_TIMEOUT = 12


def netlab(server: str, script: str, out: Path, args: list[str] | None = None, timeout: int = 120) -> Any:
    cmd = ["run", "--rm", "--network", f"container:{server}", "--cap-add", "NET_ADMIN", "--cap-add", "NET_RAW",
           "-v", f"{out}:/out", "-v", f"{TOOLS}:/tools:ro", "--entrypoint", "sh", NETLAB, "-c", script, "sh", *(args or [])]
    return R.docker(*cmd, timeout=timeout)


# ---- experiment 5: split ClientHello ---------------------------------------------------------------------------

RUN5 = r"""
set -u
LABEL=$1; PORT=$2; MODE=$3; CUTS=$4; MSS=$5; MTU=$6; OFF=$7; shift 7
O=/out/$LABEL
if [ "$MSS" != "0" ]; then iptables -t mangle -A OUTPUT -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --set-mss "$MSS"; fi
if [ "$OFF" = "1" ]; then ethtool -K lo tso off gso off gro off >/dev/null; fi
if [ "$MTU" != "0" ]; then ip link set dev lo mtu "$MTU"; fi
tcpdump -i lo --immediate-mode -U -w "$O.pcap" 'tcp port 8443 or tcp port 9443' 2>"$O.tcpdump.txt" &
TD=$!
PX=""
if [ "$MODE" != "none" ]; then
  python3 /tools/proxy.py --listen 9443 --target 127.0.0.1:8443 --mode "$MODE" --split "$CUTS" --delay-ms 100 --log "$O.proxy.jsonl" &
  PX=$!
fi
sleep 1
timeout %(t)s openssl s_client -connect 127.0.0.1:$PORT -servername app.test -alpn http/1.1 -trace "$@" </dev/null >"$O.client-trace.txt" 2>&1
echo $? >"$O.client-exit.txt"
sleep 1
kill -INT $TD 2>/dev/null
sleep 0.3
kill $PX 2>/dev/null
wait 2>/dev/null
if [ "$MTU" != "0" ]; then ip link set dev lo mtu 65536; fi
if [ "$OFF" = "1" ]; then ethtool -K lo tso on gso on gro on >/dev/null; fi
if [ "$MSS" != "0" ]; then iptables -t mangle -D OUTPUT -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --set-mss "$MSS"; fi
true
""" % {"t": CLIENT_TIMEOUT}

METHODS: list[dict[str, Any]] = [
    {"id": "direct", "port": 8443, "mode": "none", "cuts": "", "mss": 0, "mtu": 0, "what": "control: client to gateway, no proxy"},
    {"id": "proxy-passthrough", "port": 9443, "mode": "passthrough", "cuts": "", "mss": 0, "mtu": 0, "what": "control: through the proxy, record forwarded in one write"},
    {"id": "split-at-1", "port": 9443, "mode": "split", "cuts": "1", "mss": 0, "mtu": 0, "what": "first record cut after 1 byte"},
    {"id": "split-at-5", "port": 9443, "mode": "split", "cuts": "5", "mss": 0, "mtu": 0, "what": "cut after the 5-byte record header"},
    {"id": "split-at-100", "port": 9443, "mode": "split", "cuts": "100", "mss": 0, "mtu": 0, "what": "cut after 100 bytes"},
    {"id": "split-at-100-and-600", "port": 9443, "mode": "split", "cuts": "100,600", "mss": 0, "mtu": 0, "what": "cut into three pieces"},
    {"id": "mss-536", "port": 8443, "mode": "none", "cuts": "", "mss": 536, "mtu": 0,
     "what": "no proxy; iptables TCPMSS clamp to 536 (the kernel hands loopback GSO super-segments to the capture)"},
    {"id": "mss-536-offload-off", "port": 8443, "mode": "none", "cuts": "", "mss": 536, "mtu": 0, "offload_off": True,
     "what": "no proxy; TCPMSS clamp to 536 with TSO/GSO/GRO turned off on lo"},
    {"id": "mtu-576-offload-off", "port": 8443, "mode": "none", "cuts": "", "mss": 0, "mtu": 576, "offload_off": True,
     "what": "no proxy; loopback MTU 576 with TSO/GSO/GRO turned off on lo"},
    {"id": "simulated-no-reassembly", "port": 9443, "mode": "first-only", "cuts": "100", "mss": 0, "mtu": 0,
     "what": "SIMULATED broken middlebox: forwards the first 100 bytes, discards the rest"},
]


def exp5() -> None:
    folder = EV / "exp5"
    folder.mkdir(parents=True, exist_ok=True)
    rows: list[dict[str, Any]] = []
    reps = 3
    with tempfile.TemporaryDirectory() as tmp:
        certs = Path(tmp) / "certs"
        certs.mkdir()
        R.make_certs(certs)
        for kind in ["nginx", "haproxy"]:
            srv = R.Server(f"exp5-{kind}", kind, None, certs, Path(tmp))
            (folder / f"{kind}.config.txt").write_text(srv.spec["cfg"])
            problem = srv.start()
            if problem:
                rows.append({"server": kind, "server_start_failed": problem})
                continue
            for method in METHODS:
                for pid in ["hybrid-eager", "hybrid-deferred"]:
                    profile = R.PROFILES[pid]
                    for rep in range(1, reps + 1):
                        label = f"{kind}__{method['id']}__{pid}__r{rep}"
                        work = folder / "raw"
                        work.mkdir(exist_ok=True)
                        done = netlab(srv.name, RUN5, work,
                                      [label, str(method["port"]), method["mode"], method["cuts"], str(method["mss"]), str(method["mtu"]), "1" if method.get("offload_off") else "0", *profile.argv()])
                        trace = (work / f"{label}.client-trace.txt").read_text() if (work / f"{label}.client-trace.txt").exists() else ""
                        exit_code = (work / f"{label}.client-exit.txt").read_text().strip() if (work / f"{label}.client-exit.txt").exists() else None
                        row: dict[str, Any] = {"server": kind, "method": method["id"], "profile": pid, "rep": rep,
                                               "client_exit_code": exit_code, "runner_returncode": done.returncode}
                        row.update(R.summarise(profile, trace))
                        pcap = work / f"{label}.pcap"
                        try:
                            fl = flights(pcap)
                        except (ValueError, OSError) as exc:
                            fl = [{"error": str(exc)}]
                        row["connections"] = fl
                        row["error_text"] = next((ln for ln in trace.splitlines() if "error" in ln.lower() or "alert" in ln.lower()), None)
                        rows.append(row)
                        if rep > 1:  # keep the packet capture and traces of the first repetition only
                            for suffix in (".pcap", ".client-trace.txt", ".proxy.jsonl", ".tcpdump.txt", ".client-exit.txt"):
                                (work / f"{label}{suffix}").unlink(missing_ok=True)
                        seg = [c.get("segments_carrying_first_record") for c in fl if c.get("is_client_hello")]
                        print(f"{label}: exit={exit_code} ok={row['handshake_ok']} hrr={row['hello_retry_request']} "
                              f"group={row['negotiated_group_reported_by_client']} hello_segments={seg}")
            (folder / f"{kind}.server.log").write_text(srv.logs())
            srv.stop()
    (folder / "results.json").write_text(json.dumps(rows, indent=2) + "\n")
    summarize5()


def summarize5() -> None:
    """Collapse results.json into one line per (server, method, profile): evidence/exp5/summary.md."""
    folder = EV / "exp5"
    rows = json.loads((folder / "results.json").read_text())
    cells: dict[tuple[str, str, str], list[dict[str, Any]]] = {}
    for r in rows:
        cells.setdefault((r["server"], r["method"], r["profile"]), []).append(r)
    lines = ["| server | path | profile | handshakes ok | HRR | final group | hello bytes on wire | segments at gateway | client exit codes |",
             "|---|---|---|---|---|---|---|---|---|"]
    for (server, method, profile), rs in cells.items():
        legs = [next((c for c in r["connections"] if c.get("server", "").endswith(":8443") and c.get("is_client_hello")), None) for r in rs]
        segs = sorted({(c["segments_carrying_first_record"] if c["first_record_complete_in_capture"] else "incomplete") if c else "?" for c in legs}, key=str)
        wire = sorted({c["first_record_wire_bytes"] for c in legs if c})
        ok = sum(1 for r in rs if r["handshake_ok"])
        hrr = sum(1 for r in rs if r["hello_retry_request"])
        groups = sorted({str(r["negotiated_group_reported_by_client"]) for r in rs})
        codes = sorted({str(r["client_exit_code"]) for r in rs})
        lines.append(f"| {server} | {method} | {profile} | {ok}/{len(rs)} | {hrr}/{len(rs)} | {', '.join(groups)} | "
                     f"{', '.join(map(str, wire))} | {', '.join(map(str, segs))} | {', '.join(codes)} |")
    (folder / "summary.md").write_text("\n".join(lines) + "\n")
    print("\n".join(lines))


COMMANDS = {"exp5": exp5, "exp5-summary": summarize5}

if __name__ == "__main__":
    if len(sys.argv) < 2 or sys.argv[1] not in COMMANDS:
        raise SystemExit(f"usage: {sys.argv[0]} {'|'.join(COMMANDS)}")
    COMMANDS[sys.argv[1]]()
