#!/usr/bin/env python3
"""Measure facts about the official nginx and HAProxy images and write them as JSON.

Run it against images you have pulled; it never pulls. The output is what
src/pq_gateway_harness/knowledge/official_images.json is built from, so every recorded fact has a
command, an image digest and a date behind it.

    python3 tools/record_official_image_facts.py nginx:1.25 nginx:1.27 nginx:1.29 \
        haproxy:2.8 haproxy:3.0 haproxy:3.2 > facts.json
"""

from __future__ import annotations

import datetime
import json
import subprocess
import sys

PATHS = {
    "haproxy": [
        "/usr/local/etc/haproxy/errors",
        "/usr/local/etc/haproxy/errors/400.http",
        "/etc/haproxy/errors",
        "/etc/haproxy/errors/400.http",
        "/run/haproxy",
        "/var/run/haproxy",
    ],
    "nginx": [
        "/etc/nginx/nginx.conf",
        "/etc/nginx/conf.d",
        "/etc/nginx/mime.types",
        "/etc/nginx/snippets",
        "/etc/nginx/modules",
        "/usr/share/nginx/html/index.html",
    ],
}
# keyword -> a minimal haproxy config body that uses it (global section)
HAPROXY_KEYWORDS = {
    "ssl-default-bind-curves": "ssl-default-bind-curves X25519:prime256v1",
    "ssl-default-server-curves": "ssl-default-server-curves X25519:prime256v1",
}


def sh(*args: str, stdin: str | None = None) -> subprocess.CompletedProcess[str]:
    return subprocess.run(args, capture_output=True, text=True, input=stdin, check=False)


def inspect(ref: str) -> dict:
    out = sh("docker", "inspect", "--type", "image", ref)
    if out.returncode != 0:
        raise SystemExit(f"image {ref} is not present locally: {out.stderr.strip()}")
    doc = json.loads(out.stdout)[0]
    return {"id": doc["Id"], "digest": (doc.get("RepoDigests") or [None])[0], "arch": doc["Architecture"]}


def path_exists(ref: str, path: str) -> bool:
    out = sh("docker", "run", "--rm", "--network", "none", "--user", "root", "--entrypoint", "sh", ref,
             "-c", 'test -e "$1"', "sh", path)  # fmt: skip
    return out.returncode == 0


def haproxy_accepts(ref: str, body: str) -> tuple[bool, str]:
    # A listener is needed: without one, `haproxy -c` exits 2 ("no listener") even for a valid config.
    cfg = (
        f"global\n    {body}\ndefaults\n    mode http\n    timeout connect 1s\n    timeout client 1s\n"
        "    timeout server 1s\nfrontend f\n    bind :8080\n    default_backend b\nbackend b\n"
        "    server s 127.0.0.1:1\n"
    )
    out = sh("docker", "run", "--rm", "--network", "none", "-i", "--entrypoint", "sh", ref, "-c",
             "cat > /tmp/t.cfg && haproxy -c -f /tmp/t.cfg", stdin=cfg)  # fmt: skip
    text = (out.stdout + out.stderr).strip()
    line = next((ln for ln in text.splitlines() if "[ALERT]" in ln), "")
    return out.returncode == 0, line


def gateway_version(ref: str, gateway: str) -> str:
    cmd = ["nginx", "-v"] if gateway == "nginx" else ["haproxy", "-v"]
    out = sh("docker", "run", "--rm", "--network", "none", "--entrypoint", cmd[0], ref, *cmd[1:])
    text = (out.stdout + out.stderr).strip().splitlines()[0]
    return text.split("/")[-1] if gateway == "nginx" else text.split("version ")[1].split()[0]


def main(refs: list[str]) -> None:
    images = []
    for ref in refs:
        gateway = ref.split(":")[0].split("/")[-1].split("@")[0]
        meta = inspect(ref)
        entry = {
            "ref": ref,
            "gateway": gateway,
            "gateway_version": gateway_version(ref, gateway),
            **meta,
            "paths": {p: path_exists(ref, p) for p in PATHS[gateway]},
        }
        if gateway == "haproxy":
            entry["keywords"] = {}
            for kw, body in HAPROXY_KEYWORDS.items():
                ok, line = haproxy_accepts(ref, body)
                entry["keywords"][kw] = {"accepted": ok, "evidence": None if ok else line}
        images.append(entry)
    doc = {
        "schema_version": 1,
        "knowledge_version": 1,  # bump when the recorded facts change
        "tool": "tools/record_official_image_facts.py",
        "measured_utc": datetime.datetime.now(datetime.UTC).isoformat(timespec="seconds"),
        "images": images,
    }
    print(json.dumps(doc, indent=2))


if __name__ == "__main__":
    main(sys.argv[1:])
