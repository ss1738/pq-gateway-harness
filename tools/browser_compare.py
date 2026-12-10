#!/usr/bin/env python3
"""Experiment 9: compare the captured Chrome ClientHellos with the synthetic profiles measured in experiment 7."""

import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
EV = ROOT / "docs/experiments/evidence/exp9/browsers"
chrome = json.loads((EV / "chrome-decoded.json").read_text())
exp7 = json.loads((ROOT / "docs/experiments/evidence/exp7/browser/clienthello-decoded.json").read_text())
hellos = [(f"launch {i} {k}", v) for i, c in chrome["launches"].items() for k, v in c.items() if isinstance(v, dict)]
strip = lambda e: "GREASE" if e.startswith("GREASE") else e  # noqa: E731
orders = [tuple(v["extensions_in_order"]) for _, v in hellos]
stable_orders = [tuple(strip(e) for e in o) for o in orders]
prof = {k.split(" ")[0]: v for k, v in exp7.items() if "s_client" in k}
bl, he = prof["browser-like"], prof["hybrid-eager"]
cset = {strip(e) for _, v in hellos for e in v["extensions_in_order"]}
bset = set(bl["extensions_in_order"])
lines = ["# Chrome ClientHellos vs synthetic profiles (experiment 9)", "",
         f"Browser: {chrome['chrome_version']}, headless, three launches, {len(hellos)} ClientHellos with SNI `localhost`. "
         "Profiles: the `browser-like` and `hybrid-eager` s_client captures from experiment 7 (OpenSSL 3.5.10).", "",
         "| | Chrome (4 hellos) | `browser-like` | `hybrid-eager` |", "|---|---|---|---|",
         f"| Hello bytes on the wire | {', '.join(str(v['record_wire_bytes']) for _, v in hellos)} | {bl['record_wire_bytes']} | {he['record_wire_bytes']} |",
         f"| Cipher suites offered | {sorted({v['cipher_suites'] for _, v in hellos})} | {bl['cipher_suites']} | {he['cipher_suites']} |",
         f"| supported_groups | {hellos[0][1]['supported_groups']} | {bl['supported_groups']} | {he['supported_groups']} |",
         f"| Key shares (bytes) | {[(s['group'], s['key_exchange_bytes']) for s in hellos[0][1]['key_shares']]} | {[(s['group'], s['key_exchange_bytes']) for s in bl['key_shares']]} | {[(s['group'], s['key_exchange_bytes']) for s in he['key_shares']]} |",
         f"| supported_versions | {hellos[0][1]['supported_versions']} | {bl['supported_versions']} | {he['supported_versions']} |",
         f"| GREASE present | {[v['has_grease'] for _, v in hellos]} | {bl['has_grease']} | {he['has_grease']} |",
         f"| Extension count | {sorted({len(v['extensions_in_order']) for _, v in hellos})} | {len(bl['extensions_in_order'])} | {len(he['extensions_in_order'])} |",
         f"| Distinct extension orders across Chrome's 4 hellos | {len(set(stable_orders))} of {len(orders)} (GREASE entries treated as equal) | 1 (fixed) | 1 (fixed) |", "",
         f"- In Chrome's hellos and not in `browser-like`: {sorted(cset - bset)}",
         f"- In `browser-like` and not in any Chrome hello: {sorted(bset - cset)}", ""]
(EV / "comparison.md").write_text("\n".join(lines) + "\n")
print("\n".join(lines))
