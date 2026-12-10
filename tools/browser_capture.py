#!/usr/bin/env python3
"""Experiment 9, browser section: capture ClientHellos from installed browsers against a loopback throwaway server.

Chrome is launched headless three times (one fresh profile directory per launch) against a pinned nginx published
on 127.0.0.1 only; tcpdump runs in the server's network namespace. Firefox is only checked for: if it is not
installed, that is recorded and nothing is captured or inferred."""

from __future__ import annotations

import json
import shutil
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(ROOT / "tools/netlab"))
import clienthello as CH  # noqa: E402
import run_experiments as R  # noqa: E402

OUT = ROOT / "docs/experiments/evidence/exp9/browsers"
CHROME = "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"
PORT = 18443
NGINX_CFG = (ROOT / "configs/synthetic/nginx/nginx-hybrid-explicit.conf").read_text()


def sh(*a: str, **k) -> subprocess.CompletedProcess:
    return subprocess.run(list(a), capture_output=True, text=True, **k)


def raw_hellos(pcap: Path) -> list[bytes]:
    """The first ClientHello record of every TCP connection to the server port, as bytes on the wire."""
    streams: dict[tuple, bytearray] = {}
    done: set = set()
    found: list[bytes] = []
    for link, _, frame in CH.packets(pcap.read_bytes()):
        parsed = CH.tcp_payload(link, frame)
        if not parsed:
            continue
        key, _, payload = parsed
        if not payload or key in done or key[3] != 8443:
            continue
        buf = streams.setdefault(key, bytearray())
        buf += payload
        if len(buf) >= 6 and buf[0] == 0x16 and buf[5] == 1:
            need = 5 + struct.unpack(">H", bytes(buf[3:5]))[0]
            if len(buf) >= need:
                done.add(key)
                found.append(bytes(buf[:need]))
    return found


def main() -> int:
    lock = json.loads((ROOT / "images.lock.json").read_text())
    shutil.rmtree(OUT, ignore_errors=True)
    OUT.mkdir(parents=True)
    # Firefox: look, do not infer
    probes = {"ls /Applications | grep -i -E 'firefox|chrome|safari'": sh("sh", "-c", "ls /Applications | grep -i -E 'firefox|chrome|safari'").stdout,
              "mdfind \"kMDItemCFBundleIdentifier == 'org.mozilla.firefox'\"": sh("mdfind", "kMDItemCFBundleIdentifier == 'org.mozilla.firefox'").stdout,
              "which firefox": sh("sh", "-c", "which firefox || echo 'not found'").stdout}
    (OUT / "firefox-not-installed.txt").write_text("".join(f"$ {k}\n{v}\n" for k, v in probes.items()))
    version = sh(CHROME, "--version").stdout.strip()
    (OUT / "chrome-version.txt").write_text(version + "\n")
    with tempfile.TemporaryDirectory() as t:
        t = Path(t)
        certs = t / "certs"
        certs.mkdir()
        R.make_certs(certs)
        (t / "nginx.conf").write_text(NGINX_CFG)
        sh("docker", "rm", "-f", "bc-srv")
        sh("docker", "run", "-d", "--name", "bc-srv", "-p", f"127.0.0.1:{PORT}:8443", "-v", f"{t / 'nginx.conf'}:/etc/nginx/nginx.conf:ro",
           "-v", f"{certs}:/etc/pqgh:ro", lock["nginx"])
        time.sleep(2)
        captures = {}
        for i in (1, 2, 3):
            cap = t / f"cap{i}"
            cap.mkdir()
            cap.chmod(0o777)
            sh("docker", "rm", "-f", "bc-cap")
            sh("docker", "run", "-d", "--name", "bc-cap", "--network", "container:bc-srv", "-v", f"{cap}:/cap", "--entrypoint", "tcpdump",
               "pqexp-netlab:1", "-i", "any", "-U", "--immediate-mode", "-w", "/cap/x.pcap", "tcp", "port", "8443")
            time.sleep(1.5)
            prof = t / f"chrome-profile-{i}"
            proc = subprocess.run([CHROME, "--headless=new", "--disable-gpu", "--no-first-run", "--no-default-browser-check",
                                   f"--user-data-dir={prof}", "--ignore-certificate-errors", "--dump-dom", f"https://localhost:{PORT}/"],
                                  capture_output=True, text=True, timeout=90)
            time.sleep(1.5)
            sh("docker", "stop", "-t", "3", "bc-cap")
            sh("docker", "rm", "-f", "bc-cap")
            pcap = cap / "x.pcap"
            shutil.copy(pcap, OUT / f"chrome-{i}.pcap")
            hellos = raw_hellos(pcap)
            captures[i] = {"chrome_exit_code": proc.returncode, "connections_with_a_client_hello": len(hellos)}
            for j, h in enumerate(hellos, start=1):
                (OUT / f"chrome-{i}-conn{j}.clienthello.bin").write_bytes(h)
                captures[i][f"conn{j}"] = CH.decode(h) | {"record_wire_bytes": len(h)}
        (OUT / "server.log").write_text(sh("docker", "logs", "bc-srv").stdout + sh("docker", "logs", "bc-srv").stderr)
        sh("docker", "rm", "-f", "bc-srv")
    (OUT / "chrome-decoded.json").write_text(json.dumps({"chrome_version": version, "launches": captures}, indent=2) + "\n")
    for i, c in captures.items():
        print(i, {k: (v if not isinstance(v, dict) else (v["record_wire_bytes"], v["groups"][:5])) for k, v in c.items()})
    return 0


if __name__ == "__main__":
    sys.exit(main())
