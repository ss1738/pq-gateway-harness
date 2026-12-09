"""Structured run log: one JSON object per line in logs/harness.jsonl."""

from __future__ import annotations

import json
import sys
import time
from pathlib import Path
from typing import Any


class RunLog:
    """Append-only JSON-lines event log. Optionally echoes a short form to stderr."""

    def __init__(self, path: Path | None = None, verbose: bool = False) -> None:
        self.path = path
        self.verbose = verbose
        if path:
            path.parent.mkdir(parents=True, exist_ok=True)

    def event(self, kind: str, **fields: Any) -> None:
        record = {"t": round(time.time(), 3), "event": kind, **fields}
        if self.path:
            with self.path.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(record, sort_keys=True) + "\n")
        if self.verbose:
            print(f"[{kind}] " + " ".join(f"{k}={v}" for k, v in fields.items()), file=sys.stderr)
