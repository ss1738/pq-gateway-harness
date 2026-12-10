#!/usr/bin/env python3
"""S5 of experiment 9 (extractor v2; v1 read only <pre> blocks and was kept as pages-extractor-v1.json): fetch the fixed result pages and apply the written extraction rule mechanically.

Rule (docs/experiments/09-corpus.md): the first <pre> block, in document order, that is a whole nginx `server`
block with a TLS directive, or an HAProxy `frontend`/`listen` section with a `bind ... ssl` line."""

from __future__ import annotations

import hashlib
import html
import json
import re
import subprocess
import sys
from html.parser import HTMLParser
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DATE = "2026-12-10"
# (query id, rank, url), in the order the search returned them. Duplicate URLs are skipped, not re-ranked.
PAGES = [
    ("Q1", 1, "https://nginx.org/en/docs/http/ngx_http_ssl_module.html"),
    ("Q1", 2, "https://nginx.org/r/ssl_protocols"),
    ("Q1", 3, "https://nginx.org/r/ssl_ciphers"),
    ("Q2", 1, "https://docs.nginx.com/nginx/admin-guide/security-controls/terminating-ssl-http/"),
    ("Q2", 2, "https://www.nginx.com/resources/admin-guide/nginx-ssl-termination"),
    ("Q2", 3, "https://docs.nginx.com/nginx/admin-guide/security-controls/terminating-ssl-http/index.md"),
    ("Q3", 1, "https://www.haproxy.com/blog/scaling-out-ssl/"),
    ("Q3", 2, "https://digitalocean.com/community/tutorials/how-to-implement-ssl-termination-with-haproxy-on-ubuntu-14-04"),
    ("Q3", 3, "https://gist.github.com/badsyntax/b15313298486a06418ab"),
    ("Q4", 1, "https://www.haproxy.com/documentation/haproxy-configuration-tutorials/security/ssl-tls/global-tls-settings/"),
    ("Q4", 2, "https://cdn.haproxy.com/documentation/haproxy-configuration-tutorials/security/ssl-tls/global-tls-settings/"),
    ("Q4", 3, "https://discourse.haproxy.org/t/disable-certain-tls-1-3-ciphers-in-haproxy-cfg/2819"),
]


class Pre(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.depth = 0
        self.cur: list[str] = []
        self.blocks: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag in ("pre", "code"):
            self.depth += 1
        elif tag == "br" and self.depth:
            self.cur.append("\n")

    def handle_endtag(self, tag: str) -> None:
        if tag in ("pre", "code") and self.depth:
            self.depth -= 1
            if self.depth == 0:
                text = "".join(self.cur)
                if "\n" in text.strip():  # a block, not an inline snippet
                    self.blocks.append(text)
                self.cur = []

    def handle_data(self, data: str) -> None:
        if self.depth:
            self.cur.append(data)


def kind_of(block: str) -> str | None:
    if re.search(r"\bserver\s*\{", block) and re.search(r"ssl_certificate|ssl_protocols|listen[^;\n]*\bssl\b", block):
        return "nginx"
    if re.search(r"^\s*(frontend|listen)\s+\S+", block, re.M) and re.search(r"^\s*bind\b[^\n]*\bssl\b", block, re.M):
        return "haproxy"
    return None


def main() -> int:
    out = ROOT / "docs/experiments/evidence/exp9/s5"
    out.mkdir(parents=True, exist_ok=True)
    seen: dict[str, str] = {}
    rows = []
    for q, rank, url in PAGES:
        fetch_url = url + "/raw" if url.startswith("https://gist.github.com/") else url  # a gist's text is in /raw
        page = subprocess.run(["curl", "-sSL", "-m", "30", "-A", "Mozilla/5.0", "-w", "\n%{http_code}", fetch_url],
                              capture_output=True, text=True)
        body, _, code = page.stdout.rpartition("\n")
        row = {"query": q, "rank": rank, "url": url, "http": code, "accessed": DATE,
               "page_sha256": hashlib.sha256(body.encode()).hexdigest()}
        if code != "200":
            row.update(result="excluded: page not retrievable", config=None)
        elif url in seen:
            row.update(result="excluded: duplicate URL", config=None)
        else:
            seen[url] = row["page_sha256"]
            parser = Pre()
            parser.feed(body)
            blocks = [html.unescape(b) for b in parser.blocks]
            if not blocks and "```" in body:  # a markdown body
                blocks = re.findall(r"```[a-z]*\n(.*?)```", body, re.S)
            if url.startswith("https://gist.github.com/"):  # raw text: the whole gist is one file, take it whole
                blocks = [body]
            hit = next(((kind_of(b), b) for b in blocks if kind_of(b)), None)
            if hit:
                text = hit[1].strip("\n") + "\n"
                digest = hashlib.sha256(text.encode()).hexdigest()
                dup = next((r for r in rows if r.get("config_sha256") == digest), None)
                row.update(gateway=hit[0], config_sha256=digest, extracted=text,
                           result=("excluded: same content as " + dup["url"]) if dup else "included")
            else:
                row.update(result="excluded: no complete TLS config on the page", pre_blocks=len(blocks))
        rows.append(row)
        print(q, rank, code, row["result"], url)
    (out / "pages.json").write_text(json.dumps([{k: v for k, v in r.items() if k != "extracted"} for r in rows], indent=2) + "\n")
    cache = ROOT / "corpus/cache/s5"  # git-ignored: most page text has no licence that allows redistribution
    cache.mkdir(parents=True, exist_ok=True)
    for r in rows:
        if r.get("extracted"):
            (cache / f"{r['query']}-{r['rank']}.{r['gateway']}.txt").write_text(r["extracted"])
    return 0


if __name__ == "__main__":
    sys.exit(main())
