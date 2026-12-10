#!/usr/bin/env python3
"""Re-fetch the link-only corpus records and check each against the SHA-256 in corpus/INDEX.json.

  tools/corpus_fetch.py [--gen-dir DIR]   DIR is a prepared S1 generator directory (see tools/corpus_s1/README.md);
                                          without it the S1 records are reported as 'not checked'.
Text goes to corpus/cache/ (git-ignored). Needs the network. A hash mismatch is reported, never hidden."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import subprocess
import sys
from pathlib import Path
from urllib.parse import urlparse

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
sha = lambda t: hashlib.sha256(t.encode()).hexdigest()  # noqa: E731


def is_gist(url: str) -> bool:
    """True only when the URL's host is gist.github.com; a URL that merely contains the text is not."""
    return urlparse(url).hostname == "gist.github.com"


def s5(rec: dict) -> str | None:
    import corpus_s5 as S

    gist = is_gist(rec["url"])
    page = subprocess.run(["curl", "-sSL", "-m", "30", "-A", "Mozilla/5.0", rec["url"] + ("/raw" if gist else "")],
                          capture_output=True, text=True).stdout
    parser = S.Pre()
    parser.feed(page)
    blocks = [S.html.unescape(b) for b in parser.blocks]
    if gist:
        blocks = [page]
    hit = next((b for b in blocks if S.kind_of(b)), None)
    return None if hit is None else hit.strip("\n") + "\n"


def s1(rec: dict, gen: Path | None) -> str | None:
    if gen is None:
        return None
    q = re.search(r"server=(\w+)&version=([\d.]+)&config=(\w+)", rec["url"])
    server, version, profile = q.groups()  # type: ignore[union-attr]
    openssl = "3.5.5" if server == "nginx" else "3.5.9"
    out = subprocess.run(["node", "run.mjs", server, version, openssl, profile], cwd=gen, capture_output=True, text=True).stdout
    return out


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--gen-dir", type=Path)
    args = ap.parse_args()
    bad = 0
    for rec in json.loads((ROOT / "corpus/INDEX.json").read_text()):
        if rec["storage"] != "linked":
            continue
        text = s5(rec) if rec["fetch"] == "s5-page" else s1(rec, args.gen_dir)
        if text is None:
            print(f"{rec['id']}: NOT CHECKED (no text obtained)")
            continue
        body = "\n".join(text.splitlines()[1:]) + "\n" if rec["fetch"] == "s1-generate" else text
        ok = sha(body) == rec["sha256"]
        bad += not ok
        print(f"{rec['id']}: {'hash matches' if ok else 'HASH MISMATCH'}")
        if ok:
            (ROOT / "corpus/cache" / f"{rec['id']}.{rec['file_ext']}").write_text(text)
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
