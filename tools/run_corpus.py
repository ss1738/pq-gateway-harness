#!/usr/bin/env python3
"""Experiment 9: run the corpus against the pinned images. `run_corpus.py A` runs every config as obtained
(S2 wrapped); `run_corpus.py B` runs the configs that failed A with the edits in tools/corpus_edits.py.
Needs Docker and `python3 tools/corpus_fetch.py` for the link-only records."""

from __future__ import annotations

import difflib
import hashlib
import json
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
EV = ROOT / "docs/experiments/evidence/exp9"
PROFILES = ["browser-like", "pq-only", "classical-only", "tls12-only", "hybrid-deferred"]
BIN = ROOT / ".venv/bin/pqgh"

S2_WRAPPER = """events {{ worker_connections 64; }}
http {{
    server {{
        listen 443 ssl;
        ssl_certificate /etc/pqgh/site.crt;
        ssl_certificate_key /etc/pqgh/site.key;
        include /etc/pqgh-corpus/fragment.conf;
        return 200 "ok\\n";
    }}
}}
"""


def sha(t: str) -> str:
    return hashlib.sha256(t.encode()).hexdigest()


def as_obtained(rec: dict, text: str) -> tuple[str, list[str]]:
    """The text attempt A runs, and the mounts it needs (host path relative to the manifest)."""
    if rec["source"] == "S2":
        return S2_WRAPPER.format(), [f"fragment-{rec['id']}.conf:/etc/pqgh-corpus/fragment.conf:ro"]
    return text, []


def main() -> int:
    attempt = sys.argv[1]
    recs = json.loads((ROOT / "corpus/INDEX.json").read_text())
    work = ROOT / f"corpus/cache/run-{attempt}"
    shutil.rmtree(work, ignore_errors=True)
    work.mkdir(parents=True)
    out = EV / f"attempt-{attempt}"
    shutil.rmtree(out, ignore_errors=True)
    (out / "texts").mkdir(parents=True)
    final = attempt.startswith("F")  # a repeat of every config in its final form (as obtained, or with the edit rounds it needed)
    rnd = int(attempt[1:]) if attempt[0] == "B" else 0
    needed: dict[str, int] = {}
    if final:
        import corpus_edits as E
        needed = {r["id"]: 0 for r in json.loads((EV / "attempt-A/results.json").read_text()) if r["started"]}
        for n in (1, 2):
            f = EV / f"attempt-B{n}/results.json"
            if f.exists():
                needed.update({r["id"]: n for r in json.loads(f.read_text()) if r["started"]})
        for r in json.loads((EV / "attempt-A/results.json").read_text()):
            needed.setdefault(r["id"], E.rounds(r["id"]))  # never started: the most edits that are allowed
    if rnd:
        import corpus_edits as E
        prev = "A" if rnd == 1 else f"B{rnd - 1}"
        failed = json.loads((EV / f"attempt-{prev}/results.json").read_text())
        todo = {r["id"] for r in failed if not r["started"] and rnd <= E.rounds(r["id"])}
    manifest = ["configs:"]
    edit_log = {}
    for rec in recs:
        if rnd and rec["id"] not in todo:
            continue
        original = (ROOT / "corpus/cache" / f"{rec['id']}.{rec['file_ext']}").read_text()
        checked = "\n".join(original.splitlines()[1:]) + "\n" if rec.get("fetch") == "s1-generate" else original
        assert sha(checked) == rec["sha256"], rec["id"]
        text, mounts = as_obtained(rec, original)
        if rec["source"] == "S2":
            (work / f"fragment-{rec['id']}.conf").write_text(original)  # one file per config
        if final and needed[rec["id"]]:
            text, _ = E.apply(rec["id"], text, needed[rec["id"]])
        if rnd:
            text, applied = E.apply(rec["id"], text, rnd)
            diff = "".join(difflib.unified_diff(as_obtained(rec, original)[0].splitlines(True), text.splitlines(True), "as-obtained", "edited"))
            edit_log[rec["id"]] = {"operations": applied, "edited_sha256": sha(text), "diff_sha256": sha(diff), "diff_lines": diff.count("\n")}
            (ROOT / "corpus/cache" / f"{rec['id']}.edit-r{rnd}.diff").write_text(diff)
            if rec["storage"] == "stored":
                (out / f"{rec['id']}.diff").write_text(diff)
        cfg = work / f"{rec['id']}.{rec['file_ext']}"
        cfg.write_text(text)
        (out / "texts" / cfg.name).write_text(text) if rec["storage"] == "stored" else None
        manifest += [f"  - id: {rec['id']}", f"    path: {cfg.name}", f"    gateway: {rec['gateway']}", "    provision_certs: true",
                     "    source: corpus", "    license: see corpus/INDEX.json"]
        if mounts:
            manifest += ["    mounts:", *[f"      - {m}" for m in mounts]]
    (work / "manifest.yaml").write_text("\n".join(manifest) + "\n")
    lock = json.loads((ROOT / "images.lock.json").read_text())
    args = [str(BIN), "run", str(work / "manifest.yaml"), "--image", lock["nginx"], "--image", lock["haproxy"], "--policy", "web-default",
            "--output", str(work / "out"), "--timeout", "30"]
    for p in PROFILES:
        args += ["--client-profile", p]
    r = subprocess.run(args, capture_output=True, text=True, cwd=ROOT)
    (out / "run-output.txt").write_text(r.stdout + r.stderr)
    bundle = sorted(p for p in (work / "out").iterdir() if (p / "manifest.json").exists())[-1]
    m = json.loads((bundle / "manifest.json").read_text())
    cid = {c["id"]: c["path"] for c in m["configs"]}
    rows = []
    for res in m["results"]:
        cfg_id = Path(cid[res["config_id"]]).stem
        base = res["baseline"]
        profs = {p["profile"]: p for p in base["profiles"]}
        bl = profs.get("browser-like", {})
        gate = subprocess.run([str(BIN), "gate", str(bundle), "--policy", "web-default"], capture_output=True, text=True, cwd=ROOT).stdout
        row = {"id": cfg_id, "image": res["image_ref"][:20], "started": base["start"]["started"],
               "start_phase": base["start"].get("phase"), "start_failure": (base["start"].get("failure") or {}).get("summary"),
               "diagnosis": (base["start"].get("diagnosis") or {}).get("category"),
               "profiles": {n: {"ok": p["handshake_ok"], "tls": p.get("tls_version"), "group": p.get("negotiated_group"), "hrr": p.get("hello_retry_request"), "error": p.get("error")} for n, p in profs.items()},
               "gate_lines": [ln for ln in gate.splitlines() if res["config_id"] in ln]}
        rows.append(row)
    (out / "results.json").write_text(json.dumps(rows, indent=2) + "\n")
    shutil.copy(bundle / "manifest.json", out / "manifest.json")
    gate = subprocess.run([str(BIN), "gate", str(bundle), "--policy", "web-default"], capture_output=True, text=True, cwd=ROOT)
    (out / "gate-web-default.txt").write_text(gate.stdout + gate.stderr + f"exit code: {gate.returncode}\n")
    if rnd:
        (out / "edits.json").write_text(json.dumps(edit_log, indent=2) + "\n")
    for row in rows:
        bl = row["profiles"].get("browser-like", {})
        print(f"{row['id']:42} started={row['started']!s:5} browser-like={bl.get('tls')}/{bl.get('group')} hrr={bl.get('hrr')} {row['start_failure'] or ''}"[:190])
    return 0


if __name__ == "__main__":
    sys.exit(main())
