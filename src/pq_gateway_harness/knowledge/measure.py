"""Measure facts about gateway images: the one implementation behind `diagnose` and the recorder tool.

Both write the same versioned format (the one `knowledge/__init__.py` reads), so a `diagnose` run on
an official image is a valid input for official_images.json, and the two cannot drift apart.
"""

from __future__ import annotations

import datetime
from typing import Any

from pq_gateway_harness.docker.images import inspect_image
from pq_gateway_harness.docker.runner import Docker
from pq_gateway_harness.gateways.registry import gateway_of_image, get_gateway

FACTS_SCHEMA_VERSION = 1
KNOWLEDGE_VERSION = 1  # bump when the recorded facts in official_images.json change

PATHS = {
    "haproxy": [
        "/usr/local/etc/haproxy",
        "/usr/local/etc/haproxy/errors",
        "/usr/local/etc/haproxy/errors/400.http",
        "/etc/haproxy/errors",
        "/etc/haproxy/errors/400.http",
        "/run/haproxy",
        "/var/run/haproxy",
        "/var/lib/haproxy",
    ],
    "nginx": [
        "/etc/nginx/nginx.conf",
        "/etc/nginx/conf.d",
        "/etc/nginx/mime.types",
        "/etc/nginx/snippets",
        "/etc/nginx/modules",
        "/usr/share/nginx/html/index.html",
        "/var/log/nginx",
    ],
}
# keyword -> the global-section line that uses it
HAPROXY_KEYWORDS = {
    "ssl-default-bind-curves": "ssl-default-bind-curves X25519:prime256v1",
    "ssl-default-server-curves": "ssl-default-server-curves X25519:prime256v1",
}


def measure_paths(docker: Docker, ref: str, paths: list[str]) -> dict[str, bool]:
    """One `test -e` per path, as root, in a network-less container of the image."""
    script = 'for p in "$@"; do test -e "$p" && echo "present $p" || echo "absent $p"; done'
    out = docker.run(
        [
            "run",
            "--rm",
            "--network",
            "none",
            "--user",
            "root",
            "--entrypoint",
            "sh",
            ref,
            "-c",
            script,
            "sh",
            *paths,
        ]
    )
    found = {ln.split(" ", 1)[1]: ln.startswith("present") for ln in out.stdout.splitlines() if " " in ln}
    return {p: found[p] for p in paths if p in found}


def haproxy_accepts(docker: Docker, ref: str, body: str) -> dict[str, Any]:
    """Does `haproxy -c` accept `body` in the global section? A listener is included because without
    one `haproxy -c` exits 2 ("no listener") even for a valid config."""
    cfg = (
        f"global\n    {body}\ndefaults\n    mode http\n    timeout connect 1s\n    timeout client 1s\n"
        "    timeout server 1s\nfrontend f\n    bind :8080\n    default_backend b\nbackend b\n"
        "    server s 127.0.0.1:1\n"
    )
    out = docker.run(
        ["run", "--rm", "--network", "none", "-i", "--entrypoint", "sh", ref, "-c",
         "cat > /tmp/t.cfg && haproxy -c -f /tmp/t.cfg"],
        input_text=cfg,
    )  # fmt: skip
    text = (out.stdout + out.stderr).strip()
    line = next((ln for ln in text.splitlines() if "[ALERT]" in ln), None)
    return {
        "accepted": out.returncode == 0,
        "exit_code": out.returncode,
        "evidence": None if out.returncode == 0 else line,
    }


def measure_image(docker: Docker, ref: str) -> dict[str, Any]:
    """Facts for one image, in the knowledge format. `present` is False if it is not local."""
    gateway_name, image = gateway_of_image(ref)
    info = inspect_image(docker, gateway_name, image, get_gateway(gateway_name))
    entry: dict[str, Any] = {"ref": ref, "gateway": gateway_name, "present": info.present}
    if not info.present:
        return entry
    entry.update(
        gateway_version=info.gateway_version,
        id=info.id,
        digest=info.repo_digests[0] if info.repo_digests else None,
        arch=info.architecture,
        tls_library=info.tls_library,
        paths=measure_paths(docker, image, PATHS[gateway_name]),
    )
    if gateway_name == "haproxy":
        entry["keywords"] = {
            kw: haproxy_accepts(docker, image, body) for kw, body in HAPROXY_KEYWORDS.items()
        }
    return entry


def facts_document(images: list[dict[str, Any]], tool: str) -> dict[str, Any]:
    return {
        "schema_version": FACTS_SCHEMA_VERSION,
        "knowledge_version": KNOWLEDGE_VERSION,
        "tool": tool,
        "measured_utc": datetime.datetime.now(datetime.UTC).isoformat(timespec="seconds"),
        "images": images,
    }
