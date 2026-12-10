#!/usr/bin/env python3
"""Experiment 9: replay the captured Chrome ClientHello bytes against the final form of every corpus config.

This is a SEPARATE verdict source: it reports the server's first flight to a recorded real-browser hello. It is
not produced by a client profile and its result is never mixed into the profile-based tables. Needs run_corpus.py F1
to have been run (it reads that run's config texts and manifest) and tools/browser_capture.py."""

from __future__ import annotations

import json
import subprocess
import sys
import time
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from pq_gateway_harness.config.discovery import discover  # noqa: E402
from pq_gateway_harness.docker.runner import Docker  # noqa: E402
from pq_gateway_harness.docker.session import Harness  # noqa: E402
from pq_gateway_harness.gateways.registry import get_gateway  # noqa: E402

EV = ROOT / "docs/experiments/evidence/exp9"
WORK = ROOT / "corpus/cache/run-F1"
NETLAB = "pqexp-netlab:1"


def sh(*a: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(list(a), capture_output=True, text=True)


def main() -> int:
    lock = json.loads((ROOT / "images.lock.json").read_text())
    browser = sys.argv[1] if len(sys.argv) > 1 else "chrome"  # one browser per run, results in separate files
    folder = EV / ("browsers" if browser == "chrome" else f"browsers-{browser}")
    hellos = sorted(folder.glob(f"{browser}-*-conn*.clienthello.bin"))
    rows = []
    with __import__("tempfile").TemporaryDirectory() as t:
        t = Path(t)
        harness = Harness(Docker(), "pqgh-client:0.1", t, 30, t / "certs")
        harness.make_certs()
        started = {r["id"] for r in json.loads((EV / "attempt-F1/results.json").read_text()) if r["started"]}
        for entry in discover([], manifest=WORK / "manifest.yaml"):
            if entry.id not in started:
                continue
            gateway = get_gateway(entry.gateway)
            ports = gateway.tls_ports(entry.text)
            port = ports[0]
            base = harness._container_args(gateway, entry, WORK / Path(entry.path).name)
            binary, *rest = gateway.run_cmd(entry.text)
            name = f"replay-{uuid.uuid4().hex[:8]}"
            sh("docker", "run", "-d", "--name", name, "--network", "none", "--user", "root", *base, "--entrypoint", binary, lock[entry.gateway], *rest)
            ready = False
            for _ in range(40):
                probe = sh("docker", "run", "--rm", "--network", f"container:{name}", "--entrypoint", "python3", NETLAB, "-c",
                           f"import socket; socket.create_connection(('127.0.0.1',{port}),timeout=1)")
                if probe.returncode == 0:
                    ready = True
                    break
                time.sleep(0.4)
            for h in hellos if ready else []:
                r = sh("docker", "run", "--rm", "--network", f"container:{name}", "-v", f"{h}:/h.bin:ro", "-v", f"{ROOT / 'tools/netlab/replay.py'}:/replay.py:ro",
                       "--entrypoint", "python3", NETLAB, "/replay.py", str(port), "/h.bin")
                try:
                    res = json.loads(r.stdout)
                except json.JSONDecodeError:
                    res = {"error": (r.stdout + r.stderr)[-200:]}
                rows.append({"config": entry.id, "hello": h.name, **res})
            if not ready:
                rows.append({"config": entry.id, "error": "server not reachable"})
            sh("docker", "rm", "-f", name)
            print(entry.id, [(r.get("group"), r.get("hello_retry_request")) for r in rows if r["config"] == entry.id])
    name = "replay-results.json" if browser == "chrome" else f"replay-results-{browser}.json"
    (EV / name).write_text(json.dumps({"verdict_source": f"replayed {browser} ClientHello bytes, handshake not completed; not a client-profile result", "rows": rows}, indent=2) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
