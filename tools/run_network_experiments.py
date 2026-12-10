#!/usr/bin/env python3
"""Experiments 5 to 8 (network-path realism). Raw output goes to docs/experiments/evidence/exp5..exp8.

    .venv/bin/python3 tools/run_network_experiments.py exp5|exp6|exp7|exp8

Gateways run with --network none. A helper container (pqexp-netlab:1, built from docs/experiments/build/Dockerfile.netlab)
joins the gateway's network namespace and runs tcpdump, the segmenting proxy and the client there. Nothing here
writes a conclusion; docs/experiments/*.md is written from the saved output.
"""

from __future__ import annotations

import json
import re
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parent / "netlab"))
import yaml  # noqa: E402
import run_experiments as R  # noqa: E402
from pq_gateway_harness.clients.spec import parse_profile  # noqa: E402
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


# ---- experiment 6: graceful reload under load -------------------------------------------------------------------

HYBRID, CLASSICAL = "X25519MLKEM768:X25519", "X25519"
BUCKET = 0.25


def exp6() -> None:
    folder = EV / "exp6"
    folder.mkdir(parents=True, exist_ok=True)
    raw = folder / "raw"
    raw.mkdir(exist_ok=True)
    raw.chmod(0o777)
    scenarios = [("hybrid-to-classical", HYBRID, CLASSICAL), ("classical-to-hybrid", CLASSICAL, HYBRID)]
    summary: list[dict[str, Any]] = []
    reps = 3
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        certs = tmp / "certs"
        certs.mkdir()
        R.make_certs(certs)
        for kind, cmd_tail, sig in (("nginx", ["-g", "daemon off;"], "HUP"), ("haproxy", [], "USR2")):
            for scen, before, after in scenarios:
                for rep in range(1, reps + 1):
                    cfgd = tmp / f"cfg-{kind}-{scen}-{rep}"
                    cfgd.mkdir()
                    cfgd.chmod(0o777)
                    name = f"exp6-{kind}"
                    cfg_name = f"{name}.cfg"
                    cmd = (["nginx", "-c", f"/cfg/{cfg_name}"] if kind == "nginx" else ["haproxy", "-f", f"/cfg/{cfg_name}"]) + cmd_tail
                    spec = dict(R.server_spec(kind, before), mount=None, cmd=cmd)
                    srv = R.Server(name, kind, None, certs, cfgd, extra=["-v", f"{cfgd}:/cfg"], spec=spec)
                    new_cfg = R.server_spec(kind, after)["cfg"]
                    (cfgd / "new.cfg").write_text(new_cfg)
                    (cfgd / cfg_name).chmod(0o666)
                    label = f"{kind}__{scen}__r{rep}"
                    (folder / f"{kind}__{scen}.before.config.txt").write_text(srv.spec["cfg"])
                    (folder / f"{kind}__{scen}.after.config.txt").write_text(new_cfg)
                    problem = srv.start()
                    if problem:
                        summary.append({"label": label, "server_start_failed": problem})
                        continue
                    out = raw / f"{label}.connections.jsonl"
                    done = R.docker("run", "--rm", "--network", f"container:{name}", "--pid", f"container:{name}",
                                    "-v", f"{cfgd}:/cfg", "-v", f"{raw}:/out", "-v", f"{TOOLS}:/tools:ro",
                                    "--entrypoint", "python3", NETLAB, "/tools/reload_load.py", "--signal", sig,
                                    "--live-config", f"/cfg/{cfg_name}", "--new-config", "/cfg/new.cfg",
                                    "--groups", HYBRID, "--out", f"/out/{label}.connections.jsonl", timeout=120)
                    logs = R.docker("logs", "-t", name)
                    (raw / f"{label}.server.log").write_text(logs.stdout + logs.stderr)
                    srv.stop()
                    if done.returncode != 0:
                        summary.append({"label": label, "load_failed": (done.stdout + done.stderr)[-400:]})
                        continue
                    summary.append(analyse6(label, kind, scen, rep, before, after, out))
                    subprocess.run(["gzip", "-f", str(out)], check=True)
                    print(label, {k: summary[-1][k] for k in ("connections", "errors", "last_old_after_signal_ms", "first_new_after_signal_ms", "both_groups_served_window_ms")})
                    if rep > 1:
                        (raw / f"{label}.server.log").unlink(missing_ok=True)
    (folder / "results.json").write_text(json.dumps(summary, indent=2) + "\n")
    write_summary6(summary)


def analyse6(label: str, kind: str, scen: str, rep: int, before: str, after: str, path: Path) -> dict[str, Any]:
    lines = [json.loads(x) for x in path.read_text().splitlines()]
    ev = lines[0]["event"]
    conns = lines[1:]
    old_g = "X25519" if before == CLASSICAL else "X25519MLKEM768"
    new_g = "X25519MLKEM768" if before == CLASSICAL else "X25519"
    sig = ev["t_signal_sent"]
    buckets: dict[int, dict[str, int]] = {}
    for c in conns:
        b = int((c["t"] - sig) // BUCKET)
        key = c["group"] or "ERROR"
        buckets.setdefault(b, {}).setdefault(key, 0)
        buckets[b][key] += 1
    after_old = [c["t"] - sig for c in conns if c["t"] >= sig and c["group"] == old_g]
    after_new = [c["t"] - sig for c in conns if c["t"] >= sig and c["group"] == new_g]
    early_new = [c for c in conns if c["t"] < sig - 0.05 and c["group"] == new_g]
    late_old = [c for c in conns if c["t"] > sig + 0.5 and c["group"] == old_g]
    durations = sorted(c["dt"] * 1000 for c in conns)
    last_old = max(after_old) * 1000 if after_old else None
    first_new = min(after_new) * 1000 if after_new else None
    return {
        "label": label, "server": kind, "scenario": scen, "rep": rep, "group_list_before": before, "group_list_after": after,
        "signal": ev["signal"], "pid1_cmdline": ev["pid1_cmdline"],
        "config_write_to_signal_ms": round((sig - ev["t_config_written"]) * 1000, 2),
        "connections": len(conns), "errors": sum(1 for c in conns if not c["group"]),
        "groups_total": {g: sum(1 for c in conns if c["group"] == g) for g in sorted({str(c["group"]) for c in conns})},
        "new_group_in_connections_started_over_50ms_before_the_signal": len(early_new),
        "old_group_in_connections_started_over_500ms_after_the_signal": len(late_old),
        "last_old_after_signal_ms": round(last_old, 1) if last_old is not None else None,
        "first_new_after_signal_ms": round(first_new, 1) if first_new is not None else None,
        "both_groups_served_window_ms": round(last_old - first_new, 1) if last_old is not None and first_new is not None and last_old > first_new else 0,
        "connection_duration_ms_median": round(durations[len(durations) // 2], 2),
        "connection_duration_ms_p99": round(durations[int(len(durations) * 0.99)], 2),
        "old_group": old_g, "new_group": new_g,
        "buckets_250ms_from_signal": {str(k * BUCKET): v for k, v in sorted(buckets.items())},
    }


def write_summary6(rows: list[dict[str, Any]]) -> None:
    out = ["| gateway | change | rep | connections | errors | last old-group start after signal (ms) | first new-group start after signal (ms) | both served for (ms) | new group >50 ms before signal | old group >500 ms after | median / p99 connection (ms) |",
           "|---|---|---|---|---|---|---|---|---|---|---|"]
    for r in rows:
        if "connections" not in r:
            out.append(f"| {r['label']} | failed | | | | | | | | | |")
            continue
        out.append(f"| {r['server']} | {r['scenario']} | {r['rep']} | {r['connections']} | {r['errors']} | {r['last_old_after_signal_ms']} | "
                   f"{r['first_new_after_signal_ms']} | {r['both_groups_served_window_ms']} | "
                   f"{r['new_group_in_connections_started_over_50ms_before_the_signal']} | "
                   f"{r['old_group_in_connections_started_over_500ms_after_the_signal']} | "
                   f"{r['connection_duration_ms_median']} / {r['connection_duration_ms_p99']} |")
    (EV / "exp6" / "summary.md").write_text("\n".join(out) + "\n")


# ---- experiment 7: ClientHello size and key-share count ---------------------------------------------------------

EXP7_PROFILES = ["hybrid-deferred", "ks1-hybrid", "hybrid-eager", "browser-like", "ks4-large"]
R.PROFILES["browser-like"] = parse_profile(
    yaml.safe_load((R.ROOT / "src/pq_gateway_harness/clients/definitions/browser-like.yaml").read_text()), "browser-like.yaml"
)
EXP7_METHODS = [
    {"id": "direct", "mss": 0, "mtu": 0, "offload_off": False},
    {"id": "mtu-1500-offload-off", "mss": 0, "mtu": 1500, "offload_off": True},
]


def exp7() -> None:
    from clienthello import first_client_hello

    folder = EV / "exp7"
    folder.mkdir(parents=True, exist_ok=True)
    work = folder / "raw"
    work.mkdir(exist_ok=True)
    rows: list[dict[str, Any]] = []
    with tempfile.TemporaryDirectory() as tmp:
        certs = Path(tmp) / "certs"
        certs.mkdir()
        R.make_certs(certs)
        for kind in ["nginx", "haproxy"]:
            srv = R.Server(f"exp7-{kind}", kind, None, certs, Path(tmp))
            (folder / f"{kind}.config.txt").write_text(srv.spec["cfg"])
            problem = srv.start()
            if problem:
                rows.append({"server": kind, "server_start_failed": problem})
                continue
            for method in EXP7_METHODS:
                for pid in EXP7_PROFILES:
                    profile = R.PROFILES[pid]
                    for rep in range(1, 4):
                        label = f"{kind}__{method['id']}__{pid}__r{rep}"
                        done = netlab(srv.name, RUN5, work, [label, "8443", "none", "", str(method["mss"]), str(method["mtu"]),
                                                             "1" if method["offload_off"] else "0", *profile.argv()])
                        trace = (work / f"{label}.client-trace.txt").read_text()
                        row: dict[str, Any] = {"server": kind, "method": method["id"], "profile": pid, "rep": rep,
                                               "runner_returncode": done.returncode,
                                               "client_exit_code": (work / f"{label}.client-exit.txt").read_text().strip()}
                        row.update(R.summarise(profile, trace))
                        hello = first_client_hello(work / f"{label}.pcap", 8443)
                        row["client_hello_on_the_wire"] = hello
                        legs = flights(work / f"{label}.pcap")
                        leg = next((c for c in legs if c.get("is_client_hello")), {})
                        row["segments_carrying_the_hello"] = leg.get("segments_carrying_first_record")
                        row["segment_sizes"] = [x["bytes"] for x in leg.get("client_segments", [])][:6]
                        trace_len = re.search(r"ClientHello, Length=(\d+)", trace)
                        row["client_hello_length_in_trace"] = int(trace_len.group(1)) if trace_len else None
                        rows.append(row)
                        if rep > 1:
                            for suffix in (".pcap", ".client-trace.txt", ".tcpdump.txt", ".client-exit.txt"):
                                (work / f"{label}{suffix}").unlink(missing_ok=True)
                        print(f"{label}: ok={row['handshake_ok']} hrr={row['hello_retry_request']} group={row['negotiated_group_reported_by_client']} "
                              f"hello={hello['record_wire_bytes'] if hello else None} segs={row['segments_carrying_the_hello']}")
            (folder / f"{kind}.server.log").write_text(srv.logs())
            srv.stop()
    (folder / "results.json").write_text(json.dumps(rows, indent=2) + "\n")
    summarize7()


def summarize7() -> None:
    folder = EV / "exp7"
    rows = json.loads((folder / "results.json").read_text())
    cells: dict[tuple[str, str, str], list[dict[str, Any]]] = {}
    for r in rows:
        cells.setdefault((r["profile"], r["server"], r["method"]), []).append(r)
    out = ["| profile | key shares | server | path | hello bytes (wire) | handshake length | segments | ok | HRR | final group |",
           "|---|---|---|---|---|---|---|---|---|---|"]
    for (pid, server, method), rs in cells.items():
        h = rs[0]["client_hello_on_the_wire"]
        shares = ", ".join(f"{x['group']} ({x['key_exchange_bytes']} B)" for x in h["key_shares"]) if h else "?"
        sizes = sorted({r["client_hello_on_the_wire"]["record_wire_bytes"] for r in rs if r["client_hello_on_the_wire"]})
        segs = sorted({str(r["segments_carrying_the_hello"]) for r in rs})
        out.append(f"| {pid} | {shares} | {server} | {method} | {', '.join(map(str, sizes))} | "
                   f"{', '.join(sorted({str(r['client_hello_length_in_trace']) for r in rs}))} | {', '.join(segs)} | "
                   f"{sum(1 for r in rs if r['handshake_ok'])}/{len(rs)} | {sum(1 for r in rs if r['hello_retry_request'])}/{len(rs)} | "
                   f"{', '.join(sorted({str(r['negotiated_group_reported_by_client']) for r in rs}))} |")
    (folder / "summary.md").write_text("\n".join(out) + "\n")
    print("\n".join(out))


# ---- experiment 8: restart, reload and ticket-key rotation ------------------------------------------------------

import base64  # noqa: E402
import os  # noqa: E402

NGINX_CASES = [
    # id, ticket-key setup, action
    ("implicit-keys", "none", "restart"), ("implicit-keys", "none", "reload"),
    ("shared-cache", "none", "restart"), ("shared-cache", "none", "reload"),
    ("explicit-key", "K1", "restart"), ("explicit-key", "K1", "reload"),
    ("rotate-keep-old", "K1", "restart-with-K2,K1"), ("rotate-drop-old", "K1", "restart-with-K2"),
    ("control-no-change", "none", "none"),
]
HAPROXY_CASES = [
    ("implicit-keys", "none", "restart"), ("implicit-keys", "none", "reload"),
    ("explicit-key", "K1", "restart"), ("explicit-key", "K1", "reload"),
    ("rotate-keep-old", "K1", "restart-with-K2,K1"), ("rotate-drop-old", "K1", "restart-with-K2"),
    ("control-no-change", "none", "none"),
    ("one-key-file", "K1-raw", "none"),
]


def haproxy_keys(keys: list[str]) -> list[str]:
    """A 3-key file for HAProxy. It refuses fewer than 3 keys (measured, one-key-file case), and only the key in
    slot 2 encrypts new tickets (measured, haproxy-key-slots.json), so the key being tracked goes there."""
    layouts = {("K1",): ["F1", "K1", "F2"], ("K2", "K1"): ["F3", "K2", "K1"], ("K2",): ["F3", "K2", "F4"]}
    return layouts[tuple(keys)]


def ticket_config(kind: str, shared_cache: bool, keys: list[str], rep: int, raw: bool = False) -> str:
    """The pinned-image test config plus ticket settings. `keys` are names like K1; first = newest."""
    base = R.server_spec(kind, None)["cfg"]
    if kind == "haproxy" and keys and not raw:
        keys = haproxy_keys(keys)
    if kind == "nginx":
        extra = "        ssl_session_cache shared:SSL:1m;\n" if shared_cache else ""
        extra += "".join(f"        ssl_session_ticket_key /etc/pqgh/ticket-{rep}-{k}.key;\n" for k in keys)
        return base.replace('        return 200 "ok\\n";', extra + '        return 200 "ok\\n";')
    if keys:
        return base.replace("crt /etc/pqgh/site.pem", f"crt /etc/pqgh/site.pem tls-ticket-keys /etc/pqgh/ticket-{rep}-{'-'.join(keys)}.keys")
    return base


def write_keys(certs: Path, rep: int, key_sets: list[list[str]], material: dict[str, bytes]) -> None:
    for k, raw in material.items():
        (certs / f"ticket-{rep}-{k}.key").write_bytes(raw)
        (certs / f"ticket-{rep}-{k}.key").chmod(0o644)
    for names in key_sets:  # HAProxy: one base64 line per key, newest first
        (certs / f"ticket-{rep}-{'-'.join(names)}.keys").write_text("".join(base64.b64encode(material[n]).decode() + "\n" for n in names))
        (certs / f"ticket-{rep}-{'-'.join(names)}.keys").chmod(0o644)


def wait_ready(srv: R.Server) -> str | None:
    for _ in range(40):
        if R.docker("inspect", "-f", "{{.State.Running}}", srv.name).stdout.strip() != "true":
            return "container not running: " + srv.logs().strip()[-300:]
        probe = R.client_run(srv.name, ["-min_protocol", "TLSv1.3", "-max_protocol", "TLSv1.3"], trace=False, port=srv.port)
        if "CONNECTED(" in probe.stdout + probe.stderr:
            return None
        time.sleep(0.4)
    return "never listened"


def exp8_haproxy_slots() -> None:
    """Which slot of a 3-key tls-ticket-keys file encrypts new tickets? Issue under [A1,A2,A3], restart with one key kept."""
    folder = EV / "exp8"
    folder.mkdir(parents=True, exist_ok=True)
    profile = R.PROFILES["hybrid-eager"]
    results: list[dict[str, Any]] = []
    layouts = [("slot1-kept", ["A1", "B2", "B3"]), ("slot2-kept", ["B1", "A2", "B3"]), ("slot3-kept", ["B1", "B2", "A3"]),
               ("none-kept", ["B1", "B2", "B3"]), ("all-kept", ["A1", "A2", "A3"]), ("all-kept-reordered", ["A3", "A1", "A2"])]
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        certs = tmp / "certs"
        certs.mkdir()
        R.make_certs(certs)
        for rep in range(1, 4):
            mat = {n: os.urandom(80) for n in ["A1", "A2", "A3", "B1", "B2", "B3"]}

            def keyfile(names: list[str]) -> str:
                fname = f"slot-{rep}-{'-'.join(names)}.keys"
                (certs / fname).write_text("".join(base64.b64encode(mat[n]).decode() + "\n" for n in names))
                (certs / fname).chmod(0o644)
                return fname

            def cfg(names: list[str]) -> str:
                return R.server_spec("haproxy", None)["cfg"].replace("crt /etc/pqgh/site.pem", f"crt /etc/pqgh/site.pem tls-ticket-keys /etc/pqgh/{keyfile(names)}")

            for label, after in layouts:
                srv = R.Server("exp8-slot", "haproxy", None, certs, tmp, spec=dict(R.server_spec("haproxy", None), cfg=cfg(["A1", "A2", "A3"])))
                if srv.start():
                    results.append({"layout": label, "rep": rep, "server_start_failed": True})
                    continue
                sess = tmp / f"s-{label}-{rep}"
                sess.mkdir()
                sess.chmod(0o777)
                mount = [f"{sess}:/sess"]
                R.client_run(srv.name, profile.argv(), mounts=mount, extra=["-sess_out", "/sess/s.pem", "-ign_eof"], stdin=R.REQUEST, alpn="http/1.1")
                srv.cfg_path.write_text(cfg(after))
                R.docker("restart", "-t", "2", srv.name)
                wait_ready(srv)
                res = R.client_run(srv.name, profile.argv(), mounts=mount, extra=["-sess_in", "/sess/s.pem", "-ign_eof"], stdin=R.REQUEST, alpn="http/1.1")
                info = R.summarise_resumption(res.stdout + res.stderr)
                results.append({"layout": label, "keys_before": ["A1", "A2", "A3"], "keys_after": after, "rep": rep, "accepted": info["reused"], "session_line": info["session_line"]})
                srv.stop()
    (folder / "haproxy-key-slots.json").write_text(json.dumps(results, indent=2) + "\n")
    for label, _ in layouts:
        got = [r["accepted"] for r in results if r["layout"] == label]
        print(label, f"{sum(got)}/{len(got)} accepted")


def exp8() -> None:
    folder = EV / "exp8"
    folder.mkdir(parents=True, exist_ok=True)
    raw = folder / "raw"
    raw.mkdir(exist_ok=True)
    profile = R.PROFILES["hybrid-eager"]
    rows: list[dict[str, Any]] = []
    reps = 3
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        certs = tmp / "certs"
        certs.mkdir()
        R.make_certs(certs)
        for kind, cases in (("nginx", NGINX_CASES), ("haproxy", HAPROXY_CASES)):
            for case, keys0, action in cases:
                for rep in range(1, reps + 1):
                    label = f"{kind}__{case}__{action}__r{rep}"
                    material = {n: os.urandom(80) for n in ("K1", "K2", "F1", "F2", "F3", "F4")}
                    write_keys(certs, rep, [["K1"], *[haproxy_keys(k) for k in (["K1"], ["K2", "K1"], ["K2"])]], material)
                    shared = case == "shared-cache"
                    cfg0 = ticket_config(kind, shared, ["K1"] if keys0.startswith("K1") else [], rep, raw=keys0 == "K1-raw")
                    spec = dict(R.server_spec(kind, None), cfg=cfg0)
                    srv = R.Server(f"exp8-{kind}", kind, None, certs, tmp, spec=spec)
                    row: dict[str, Any] = {"server": kind, "case": case, "action": action, "rep": rep, "ticket_keys_before": keys0}
                    problem = srv.start()
                    if problem:
                        row["server_start_failed"] = problem
                        rows.append(row)
                        continue
                    sess = tmp / f"sess-{label}"
                    sess.mkdir()
                    sess.chmod(0o777)
                    mount = [f"{sess}:/sess"]
                    full = R.client_run(srv.name, profile.argv(), mounts=mount, extra=["-sess_out", "/sess/s.pem", "-ign_eof"], stdin=R.REQUEST, alpn="http/1.1")
                    full_text = full.stdout + full.stderr
                    row["full"] = R.summarise_resumption(full_text)
                    row["full"]["session_file_bytes"] = (sess / "s.pem").stat().st_size if (sess / "s.pem").exists() else None
                    # the action
                    if action in ("restart", "restart-with-K2,K1", "restart-with-K2"):
                        if action != "restart":
                            names = ["K2", "K1"] if action.endswith("K2,K1") else ["K2"]
                            srv.cfg_path.write_text(ticket_config(kind, shared, names, rep))
                        R.docker("restart", "-t", "2", srv.name)
                        row["restart_wait"] = wait_ready(srv)
                    elif action == "reload":
                        R.docker("kill", "-s", "HUP" if kind == "nginx" else "USR2", srv.name)
                        time.sleep(1.5)
                        row["restart_wait"] = wait_ready(srv)
                    res = R.client_run(srv.name, profile.argv(), mounts=mount, extra=["-sess_in", "/sess/s.pem", "-ign_eof"], stdin=R.REQUEST, alpn="http/1.1")
                    res_text = res.stdout + res.stderr
                    row["resumption_attempt"] = R.summarise_resumption(res_text)
                    row["resumption_attempt"]["server_hello_has_pre_shared_key"] = any(
                        m["message"] == "ServerHello" and "psk" in m.get("extensions", []) and not m.get("hello_retry_request")
                        for m in row["resumption_attempt"]["messages"]
                    )
                    row["accepted"] = row["resumption_attempt"]["reused"]
                    if rep == 1:
                        (raw / f"{label}.full.client-trace.txt").write_text(full_text)
                        (raw / f"{label}.resumption.client-trace.txt").write_text(res_text)
                        (raw / f"{label}.server.log").write_text(srv.logs())
                        (raw / f"{label}.config.txt").write_text(srv.cfg_path.read_text())
                    srv.stop()
                    rows.append(row)
                    print(f"{label}: accepted={row['accepted']} full_group={row['full']['negotiated_tls13_group_line']} "
                          f"after_group={row['resumption_attempt']['negotiated_tls13_group_line']} line={row['resumption_attempt']['session_line']}")
    (folder / "results.json").write_text(json.dumps(rows, indent=2) + "\n")
    summarize8()


def summarize8() -> None:
    folder = EV / "exp8"
    rows = json.loads((folder / "results.json").read_text())
    cells: dict[tuple[str, str, str], list[dict[str, Any]]] = {}
    for r in rows:
        cells.setdefault((r["server"], r["case"], r["action"]), []).append(r)
    out = ["| gateway | ticket keys | action | resumption accepted | group of the first session | group after the attempt | server hello carried a PSK |",
           "|---|---|---|---|---|---|---|"]
    for (server, case, action), rs in cells.items():
        ok = [r for r in rs if "resumption_attempt" in r]
        if not ok:
            why = str(rs[0].get("server_start_failed", "?")).replace("\n", " ")[:90]
            out.append(f"| {server} | {case} | {action} | server did not start: {why} | | | |")
            continue
        acc = sum(1 for r in ok if r["accepted"])
        g1 = sorted({str(r["full"]["negotiated_tls13_group_line"]) for r in ok})
        g2 = sorted({str(r["resumption_attempt"]["negotiated_tls13_group_line"]) for r in ok})
        psk = sum(1 for r in ok if r["resumption_attempt"]["server_hello_has_pre_shared_key"])
        out.append(f"| {server} | {case} | {action} | {acc}/{len(ok)} | {', '.join(g1)} | {', '.join(g2)} | {psk}/{len(ok)} |")
    (folder / "summary.md").write_text("\n".join(out) + "\n")
    print("\n".join(out))


COMMANDS = {"exp8-haproxy-slots": exp8_haproxy_slots, "exp8": exp8, "exp8-summary": summarize8, "exp7": exp7, "exp7-summary": summarize7, "exp5": exp5, "exp5-summary": summarize5, "exp6": exp6}

if __name__ == "__main__":
    if len(sys.argv) < 2 or sys.argv[1] not in COMMANDS:
        raise SystemExit(f"usage: {sys.argv[0]} {'|'.join(COMMANDS)}")
    COMMANDS[sys.argv[1]]()
