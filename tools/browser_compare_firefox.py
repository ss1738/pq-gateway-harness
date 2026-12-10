#!/usr/bin/env python3
"""Experiment 9: compare the captured Firefox ClientHellos with the synthetic profiles of experiment 7.
Firefox only: nothing here is computed from or inferred from the Chrome capture."""

import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
EV = ROOT / "docs/experiments/evidence/exp9/browsers-firefox"
ff = json.loads((EV / "firefox-decoded.json").read_text())
exp7 = json.loads((ROOT / "docs/experiments/evidence/exp7/browser/clienthello-decoded.json").read_text())
hellos = [v for c in ff["launches"].values() for v in c.values() if isinstance(v, dict)]
prof = {k.split(" ")[0]: v for k, v in exp7.items() if "s_client" in k}
bl, he = prof["browser-like"], prof["hybrid-eager"]
f0 = hellos[0]
fset = {e for v in hellos for e in v["extensions_in_order"]}
bset = set(bl["extensions_in_order"])
shares = lambda v: [(s["group"], s["key_exchange_bytes"]) for s in v["key_shares"]]  # noqa: E731
lines = ["# Firefox ClientHellos vs synthetic profiles (experiment 9)", "",
         f"Browser: {ff['firefox_version']} (Mozilla's official download), headless, three launches, {len(hellos)} ClientHellos "
         "with SNI `localhost`. Profiles: the `browser-like` and `hybrid-eager` s_client captures from experiment 7.", "",
         "| | Firefox | `browser-like` | `hybrid-eager` |", "|---|---|---|---|",
         f"| Hello bytes on the wire | {sorted({v['record_wire_bytes'] for v in hellos})} (all {len(hellos)} hellos) | {bl['record_wire_bytes']} | {he['record_wire_bytes']} |",
         f"| Cipher suites offered | {sorted({v['cipher_suites'] for v in hellos})} | {bl['cipher_suites']} | {he['cipher_suites']} |",
         f"| supported_groups | {f0['supported_groups']} | {bl['supported_groups']} | {he['supported_groups']} |",
         f"| Key shares (bytes) | {shares(f0)} | {shares(bl)} | {shares(he)} |",
         f"| supported_versions | {f0['supported_versions']} | {bl['supported_versions']} | {he['supported_versions']} |",
         f"| GREASE present | {sorted({v['has_grease'] for v in hellos})} | {bl['has_grease']} | {he['has_grease']} |",
         f"| Extension count | {sorted({len(v['extensions_in_order']) for v in hellos})} | {len(bl['extensions_in_order'])} | {len(he['extensions_in_order'])} |",
         f"| Distinct extension orders across Firefox's {len(hellos)} hellos | {len({tuple(v['extensions_in_order']) for v in hellos})} | 1 (fixed) | 1 (fixed) |", "",
         f"- In Firefox's hellos and not in `browser-like`: {sorted(fset - bset)}",
         f"- In `browser-like` and not in any Firefox hello: {sorted(bset - fset)}",
         f"- Firefox extension order: {f0['extensions_in_order']}", ""]
(EV / "comparison.md").write_text("\n".join(lines) + "\n")
print("\n".join(lines))
