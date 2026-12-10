#!/usr/bin/env python3
"""Step 4: run `pqgh gate` on the demo bundle and on configs with the hybrid group removed.

Writes docs/evidence/step4-gate/. Needs Docker and the pinned images (images.lock.json)."""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "docs/evidence/step4-gate"
BIN = ROOT / ".venv/bin/pqgh"
POLICIES = ["web-default", "fips-hybrid", "cnsa-kex", "cnsa-kex-allow-hybrid"]
sys.path.insert(0, str(ROOT / "src"))


def sh(args: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(args, capture_output=True, text=True, cwd=ROOT)


def gate_all(bundle: Path, label: str, rows: list[dict[str, object]]) -> None:
    for policy in POLICIES:
        r = sh([str(BIN), "gate", str(bundle), "--policy", policy])
        name = f"gate-{label}-{policy}.txt"
        (OUT / name).write_text(f"$ pqgh gate <bundle> --policy {policy}\n{r.stdout}{r.stderr}exit code: {r.returncode}\n")
        rows.append({"bundle": label, "policy": policy, "exit_code": r.returncode, "file": name, "lines": r.stdout.strip().splitlines()})


def main() -> int:
    from pq_gateway_harness.gateways.registry import get_gateway
    from pq_gateway_harness.mutations.catalog import get_mutations

    lock = json.loads((ROOT / "images.lock.json").read_text())
    shutil.rmtree(OUT, ignore_errors=True)
    OUT.mkdir(parents=True)
    rows: list[dict[str, object]] = []
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        # A. the shipped demo, which gates web-default only
        demo = tmp / "demo"
        d = sh([str(BIN), "demo", "--output", str(demo)])
        (OUT / "demo-output.txt").write_text(d.stdout + d.stderr)
        bundle = sorted(p for p in demo.iterdir() if (p / "manifest.json").exists())[-1]
        gate_all(bundle, "demo", rows)
        # B. the same two configs, original and with the hybrid group removed, all four policies
        cfg = tmp / "cfg"
        cfg.mkdir()
        (OUT / "mutated-configs").mkdir()
        mutation = get_mutations(["hybrid-removal"])[0]
        for gw, src in (("nginx", "configs/synthetic/nginx/nginx-hybrid-explicit.conf"),
                        ("haproxy", "configs/synthetic/haproxy/haproxy-hybrid-explicit.cfg")):
            text = (ROOT / src).read_text()
            suffix = Path(src).suffix
            (cfg / f"{gw}-original{suffix}").write_text(text)
            outcome = mutation.apply(get_gateway(gw), text)
            if not outcome.applied or outcome.text is None:
                print("mutation not applied", gw, outcome.note)
                return 2
            (cfg / f"{gw}-hybrid-removed{suffix}").write_text(outcome.text)
            (OUT / "mutated-configs" / f"{gw}-hybrid-removed{suffix}").write_text(outcome.text)
            (OUT / "mutated-configs" / f"{gw}-hybrid-removed.diff").write_text(outcome.diff)
        args = [str(BIN), "run", str(cfg), "--image", lock["nginx"], "--image", lock["haproxy"],
                "--client-profile", "browser-like", "--client-profile", "pq-only", "--client-profile", "classical-only",
                "--client-profile", "tls12-only", "--output", str(tmp / "out")]
        for p in POLICIES:
            args += ["--policy", p]
        r = sh(args)
        (OUT / "run-output.txt").write_text("$ " + " ".join(a.replace(str(tmp), "<tmp>") for a in args) + "\n" + r.stdout + r.stderr)
        runs = sorted(p for p in (tmp / "out").iterdir() if (p / "manifest.json").exists())
        gate_all(runs[-1], "mutated", rows)
        for label, b in (("demo", bundle), ("mutated", runs[-1])):
            shutil.copy(b / "manifest.json", OUT / f"manifest-{label}.json")
    (OUT / "results.json").write_text(json.dumps(rows, indent=2) + "\n")
    for r in rows:
        print(r["bundle"], r["policy"], "exit", r["exit_code"])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
