#!/usr/bin/env python3
"""Experiment 9: write corpus/INDEX.json, corpus/files/ (redistributable only) and corpus/cache/ (everything).

Applies the selection in docs/experiments/09-corpus.md. Sources are read from a scratch directory that holds
the clones named in the records; pass it as argv[1]."""

from __future__ import annotations

import hashlib
import html
import json
import re
import shutil
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCR = Path(sys.argv[1])
DATE = "2026-12-10"
sha = lambda t: hashlib.sha256(t.encode()).hexdigest()  # noqa: E731
records: list[dict] = []


def add(rec: dict, text: str, ext: str) -> None:
    rec["file_ext"] = ext
    rec["sha256"] = rec.get("sha256") or sha(text)
    rec["accessed"] = DATE
    (ROOT / "corpus/cache").mkdir(parents=True, exist_ok=True)
    (ROOT / "corpus/cache" / f"{rec['id']}.{ext}").write_text(text)
    if rec["storage"] == "stored":
        (ROOT / "corpus/files" / f"{rec['id']}.{ext}").write_text(text)
    records.append(rec)


# S1 (link-only: licence of the output is not stated)
gl = (SCR / "gen/guideline-fetched.json").read_bytes()
for server, ext, ver in (("nginx", "conf", "1.29.8"), ("haproxy", "cfg", "3.2.28")):
    for profile in ("modern", "intermediate"):
        text = (SCR / f"gen/{server}-{profile}.{ext}").read_text()
        body = "\n".join(text.splitlines()[1:]) + "\n"  # the first line holds the generation date
        add({"id": f"s1-{server}-{profile}", "source": "S1", "gateway": server,
             "url": f"https://configurator.tlsref.org/#server={server}&version={ver}&config={profile}&hsts&guideline=6.0",
             "version": "tlsref/configurator 6bcb59583f74830cbcfb5cb7a8e985c357ab8864, guideline 6.0 "
                        f"(sha256 {hashlib.sha256(gl).hexdigest()})",
             "license": "generator MPL-2.0; licence of its output not stated", "storage": "linked",
             "fetch": "s1-generate", "sha256_note": "SHA-256 of the output without its dated first line",
             "sha256": sha(body)}, text, ext)

# S2 (stored, Apache-2.0)
cb = SCR / "certbot/certbot/src/certbot/_internal/plugins/nginx/tls_configs"
for f in sorted(cb.glob("options-ssl-nginx*.conf")):
    name = f.stem.replace("options-ssl-nginx", "").strip("-") or "default"
    add({"id": f"s2-certbot-{name}", "source": "S2", "gateway": "nginx", "fragment": True,
         "url": f"https://github.com/certbot/certbot/blob/757059260237c5535d5bdf4df1c61fbd4ade6062/certbot/src/certbot/_internal/plugins/nginx/tls_configs/{f.name}",
         "version": "certbot 757059260237c5535d5bdf4df1c61fbd4ade6062 (2026-12-09)", "license": "Apache-2.0",
         "storage": "stored"}, f.read_text(), "conf")

# S3 (stored, BSD-2-Clause: LICENSE of github.com/nginx/nginx.org)
xml = (SCR / "nginxorg/xml/en/docs/http/configuring_https_servers.xml").read_text()
for block in re.findall(r"<programlisting>\n(.*?)</programlisting>", xml, re.S):
    if re.search(r"\bserver\s*\{", block) and "ssl_certificate" in block:
        text = html.unescape(re.sub(r"</?b>", "", block))
        add({"id": "s3-nginx-docs-https", "source": "S3", "gateway": "nginx", "fragment": True,
             "url": "https://nginx.org/en/docs/http/configuring_https_servers.html",
             "version": "nginx/nginx.org 663bba746b6ccfe5a9de32d1cc67bc309d0e898d (2026-12-09), "
                        "xml/en/docs/http/configuring_https_servers.xml, first example",
             "license": "BSD-2-Clause (LICENSE of the nginx.org repository)", "storage": "stored"}, text, "conf")
        break

# S4 (stored, GPL-2.0 with the OpenSSL exception: the LICENSE file of haproxy/haproxy)
for name in ("acme-lua", "basic-config-edge", "keylog-test"):
    f = SCR / f"haproxy-src/examples/{name}.cfg"
    add({"id": f"s4-haproxy-{name}", "source": "S4", "gateway": "haproxy",
         "url": f"https://github.com/haproxy/haproxy/blob/03763d80500d3c454b39abed20c4a9c1470e1f27/examples/{name}.cfg",
         "version": "haproxy 03763d80500d3c454b39abed20c4a9c1470e1f27 (2026-12-10)",
         "license": "GPL-2.0 with OpenSSL exemption (LICENSE of the haproxy repository)", "storage": "stored"},
        f.read_text(), "cfg")

# S5 (Q1-1 stored: the page is part of nginx.org; Q2-1 and Q3-3 link-only: no licence read)
pages = {(p["query"], p["rank"]): p for p in json.loads((ROOT / "docs/experiments/evidence/exp9/s5/pages.json").read_text())}
cache = ROOT / "corpus/cache/s5"
for (q, r, ident, ext, gw, lic, storage) in (
    ("Q1", 1, "s5-q1-1-nginx-ssl-module", "conf", "nginx", "BSD-2-Clause (nginx.org documentation source)", "stored"),
    ("Q2", 1, "s5-q2-1-nginx-com-ssl-termination", "conf", "nginx", "not stated on the page; treated as unclear", "linked"),
    ("Q3", 3, "s5-q3-3-gist-haproxy-ssl-termination", "cfg", "haproxy", "no licence on the gist; unclear", "linked"),
):
    p = pages[(q, r)]
    text = (cache / f"{q}-{r}.{gw}.txt").read_text()
    assert sha(text) == p["config_sha256"]
    add({"id": ident, "source": "S5", "gateway": gw, "url": p["url"],
         "version": f"page body sha256 {p['page_sha256']}", "license": lic, "storage": storage,
         "fetch": "s5-page", "search": f"{q} rank {r}"}, text, ext)

(ROOT / "corpus/INDEX.json").write_text(json.dumps(records, indent=2) + "\n")
print(len(records), "records;", sum(r["storage"] == "stored" for r in records), "stored,",
      sum(r["storage"] == "linked" for r in records), "link-only")
