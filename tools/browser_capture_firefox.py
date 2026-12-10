#!/usr/bin/env python3
"""Experiment 9, browser section: capture Firefox ClientHellos. Same method as tools/browser_capture.py (Chrome) and
the same server, but its own output directory: nothing here is shared with, or inferred from, the Chrome capture.

Firefox (installed from Mozilla's download, see install-and-verification.txt) is launched headless three times,
each with a fresh profile that has telemetry, update checks and captive-portal probing switched off."""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(ROOT / "tools/netlab"))
import browser_capture as BC  # noqa: E402  (raw_hellos, sh, NGINX_CFG, PORT)
import clienthello as CH  # noqa: E402
import run_experiments as R  # noqa: E402

OUT = ROOT / "docs/experiments/evidence/exp9/browsers-firefox"
APP = Path.home() / "Applications/Firefox.app"
FIREFOX = APP / "Contents/MacOS/firefox"
PREFS = """user_pref("datareporting.policy.dataSubmissionEnabled", false);
user_pref("datareporting.healthreport.uploadEnabled", false);
user_pref("toolkit.telemetry.enabled", false);
user_pref("toolkit.telemetry.unified", false);
user_pref("app.update.auto", false);
user_pref("app.update.enabled", false);
user_pref("app.update.checkInterval", 31536000);
user_pref("network.captive-portal-service.enabled", false);
user_pref("network.connectivity-service.enabled", false);
user_pref("browser.safebrowsing.malware.enabled", false);
user_pref("browser.safebrowsing.phishing.enabled", false);
user_pref("extensions.update.enabled", false);
user_pref("browser.shell.checkDefaultBrowser", false);
user_pref("browser.startup.homepage_override.mstone", "ignore");
"""


def main() -> int:
    lock = json.loads((ROOT / "images.lock.json").read_text())
    OUT.mkdir(parents=True, exist_ok=True)
    for old in OUT.glob("firefox-*"):
        old.unlink()
    version = BC.sh(str(FIREFOX), "--version").stdout.strip()
    (OUT / "firefox-version.txt").write_text(version + "\n")
    (OUT / "profile-prefs.txt").write_text(PREFS)
    captures: dict[int, dict] = {}
    with tempfile.TemporaryDirectory() as t:
        t = Path(t)
        certs = t / "certs"
        certs.mkdir()
        R.make_certs(certs)
        (t / "nginx.conf").write_text(BC.NGINX_CFG)
        BC.sh("docker", "rm", "-f", "bc-srv")
        BC.sh("docker", "run", "-d", "--name", "bc-srv", "-p", f"127.0.0.1:{BC.PORT}:8443", "-v", f"{t / 'nginx.conf'}:/etc/nginx/nginx.conf:ro",
              "-v", f"{certs}:/etc/pqgh:ro", lock["nginx"])
        time.sleep(2)
        for i in (1, 2, 3):
            cap = t / f"cap{i}"
            cap.mkdir()
            cap.chmod(0o777)
            BC.sh("docker", "rm", "-f", "bc-cap")
            BC.sh("docker", "run", "-d", "--name", "bc-cap", "--network", "container:bc-srv", "-v", f"{cap}:/cap", "--entrypoint", "tcpdump",
                  "pqexp-netlab:1", "-i", "any", "-U", "--immediate-mode", "-w", "/cap/x.pcap", "tcp", "port", "8443")
            time.sleep(1.5)
            prof = t / f"ff-profile-{i}"
            prof.mkdir()
            (prof / "user.js").write_text(PREFS)
            try:
                # Started through LaunchServices: launched directly from this tool's shell, Firefox reported
                # "Could not find profile folder" for every profile path (measured, 3 variants); `open -W` waits for it to exit.
                proc = subprocess.run(["open", "-n", "-W", "-a", str(APP), "--args", "--headless", "--no-remote", "--profile", str(prof),
                                       "--screenshot", str(t / f"shot{i}.png"), f"https://localhost:{BC.PORT}/"],
                                      capture_output=True, text=True, timeout=90)
                rc = proc.returncode
            except subprocess.TimeoutExpired:
                rc = "timeout"
            time.sleep(1.5)
            BC.sh("docker", "stop", "-t", "3", "bc-cap")
            BC.sh("docker", "rm", "-f", "bc-cap")
            pcap = cap / "x.pcap"
            shutil.copy(pcap, OUT / f"firefox-{i}.pcap")
            hellos = BC.raw_hellos(pcap)
            captures[i] = {"firefox_exit_code": rc, "connections_with_a_client_hello": len(hellos)}
            for j, h in enumerate(hellos, start=1):
                (OUT / f"firefox-{i}-conn{j}.clienthello.bin").write_bytes(h)
                captures[i][f"conn{j}"] = CH.decode(h) | {"record_wire_bytes": len(h)}
        log = BC.sh("docker", "logs", "bc-srv")
        (OUT / "server.log").write_text(log.stdout + log.stderr)
        BC.sh("docker", "rm", "-f", "bc-srv")
    (OUT / "firefox-decoded.json").write_text(json.dumps({"firefox_version": version, "launches": captures}, indent=2) + "\n")
    for i, c in captures.items():
        print(i, {k: (v if not isinstance(v, dict) else (v["record_wire_bytes"], v["supported_groups"][:5])) for k, v in c.items()})
    return 0


if __name__ == "__main__":
    sys.exit(main())
