#!/usr/bin/env python3
"""A port of the line-hash algorithm in github/codeql-action `src/fingerprints.ts` (commit 819595899d1c, the one the
Action pins), used only to explain the warning GitHub prints when a SARIF already carries its own
`primaryLocationLineHash`. Not used by the harness. Verified against two values GitHub printed in CI
(`docs/evidence/action-run/job-log-push.txt`): see `fingerprint-experiment.txt` in that directory.

  tools/github_line_hash.py FILE [LINE]    prints the value GitHub would calculate for LINE (default 1)"""

from __future__ import annotations

import sys
from collections.abc import Callable

BLOCK = 100
MASK = (1 << 64) - 1
MOD = 37
EOF_CHAR = 65535
FIRST_MOD = pow(MOD, BLOCK, 1 << 64)


def line_hashes(text: str, callback: Callable[[int, str], None]) -> None:
    window = [0] * BLOCK
    line_numbers = [-1] * BLOCK
    state = {"raw": 0, "index": 0, "line": 0, "start": True, "cr": False}
    counts: dict[str, int] = {}

    def output() -> None:
        hv = format(state["raw"] & MASK, "x")
        counts[hv] = counts.get(hv, 0) + 1
        callback(line_numbers[state["index"]], f"{hv}:{counts[hv]}")
        line_numbers[state["index"]] = -1

    def update(cur: int) -> None:
        i = state["index"]
        begin = window[i]
        window[i] = cur
        state["raw"] = (MOD * state["raw"] + cur - FIRST_MOD * begin) & MASK
        state["index"] = (i + 1) % BLOCK

    def process(cur: int) -> None:
        if cur in (32, 9) or (state["cr"] and cur == 10):
            state["cr"] = False
            return
        if cur == 13:
            cur = 10
            state["cr"] = True
        else:
            state["cr"] = False
        if line_numbers[state["index"]] != -1:
            output()
        if state["start"]:
            state["start"] = False
            state["line"] += 1
            line_numbers[state["index"]] = state["line"]
        if cur == 10:
            state["start"] = True
        update(cur)

    for ch in text:
        process(ord(ch))
    process(EOF_CHAR)
    for _ in range(BLOCK):
        if line_numbers[state["index"]] != -1:
            output()
        update(0)


def hash_of_line(text: str, line: int = 1) -> str:
    found: list[str] = []
    line_hashes(text, lambda n, h: found.append(h) if n == line else None)
    return found[0]


if __name__ == "__main__":
    path = sys.argv[1]
    ln = int(sys.argv[2]) if len(sys.argv) > 2 else 1
    print(hash_of_line(open(path, encoding="utf-8").read(), ln))
