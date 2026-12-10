#!/usr/bin/env python3
"""Experiment 9: turn attempt-A/B1/B2/F1-F3 results into docs/experiments/evidence/exp9/summary.md."""

import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
EV = ROOT / "docs/experiments/evidence/exp9"
load = lambda n: {r["id"]: r for r in json.loads((EV / n / "results.json").read_text())}  # noqa: E731
A, B1, B2 = load("attempt-A"), load("attempt-B1"), load("attempt-B2")
F = [load(f"attempt-F{i}") for i in (1, 2, 3)]
recs = {r["id"]: r for r in json.loads((ROOT / "corpus/INDEX.json").read_text())}
edits = {}
for n in ("B1", "B2"):
    e = EV / f"attempt-{n}/edits.json"
    if e.exists():
        edits.update(json.loads(e.read_text()))

def sig(r):  # everything that matters for comparing repeats
    return json.dumps({"started": r["started"], "profiles": r["profiles"], "gate": [g.split("  ")[-1] for g in r["gate_lines"]]}, sort_keys=True)

identical = all(sig(F[0][i]) == sig(F[k][i]) for i in F[0] for k in (1, 2))
lines = [f"Three repeats of the final pass identical in every profile, group, HRR and gate line: **{identical}**\n",
         "| Config | Gateway | Starts as obtained | Edits needed | Starts finally | browser-like | HRR (hybrid-deferred) | pq-only | classical-only | tls12-only | web-default gate |",
         "|---|---|---|---|---|---|---|---|---|---|---|"]
tally = {"keeps": 0, "tls12": 0, "drops": 0, "fails": 0, "other": 0}
for cid in recs:
    f = F[0][cid]
    p = f["profiles"]
    bl = p.get("browser-like", {})
    kinds = sorted({o["kind"] for o in edits.get(cid, {}).get("operations", [])})
    n_edit = len(edits.get(cid, {}).get("operations", []))
    desc = lambda x: "-" if not x else (f"{x['tls']} {x['group']}" if x["ok"] else f"fails ({(x['error'] or '')[:28]})")  # noqa: E731
    if not f["started"]:
        tally["fails"] += 1
        cell = ["fails to start"] + ["-"] * 4
        gate = "not evaluated"
    else:
        if bl.get("ok") and bl["group"] == "X25519MLKEM768":
            tally["keeps"] += 1
        elif not bl.get("ok") and p.get("tls12-only", {}).get("ok"):
            tally["tls12"] += 1
        elif bl.get("ok"):
            tally["drops"] += 1
        else:
            tally["other"] += 1
        cell = [desc(bl), str(p["hybrid-deferred"]["hrr"]) + (f" ({p['hybrid-deferred']['group']})" if p["hybrid-deferred"]["ok"] else ""), desc(p["pq-only"]), desc(p["classical-only"]), desc(p["tls12-only"])]
        gate = ("PASS" if any(g.startswith("PASS") for g in f["gate_lines"]) else "FAIL")
    lines.append(f"| `{cid}` | {recs[cid]['gateway']} | {'yes' if A[cid]['started'] else 'no'} | {str(n_edit) + ' (' + ', '.join(kinds) + ')' if n_edit else '-'} | {'yes' if f['started'] else 'no'} | " + " | ".join(cell) + f" | {gate} |")
lines += ["", f"Tally (browser-like, final form, n = {len(recs)}): keeps X25519MLKEM768 **{tally['keeps']}**; TLS 1.2 only, so no hybrid is possible "
          f"**{tally['tls12']}**; completes on another group (silently drops) **{tally['drops']}**; fails to start **{tally['fails']}**; other {tally['other']}."]
(EV / "summary.md").write_text("\n".join(lines) + "\n")
print("\n".join(lines))
