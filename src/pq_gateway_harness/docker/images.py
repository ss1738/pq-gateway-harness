"""Image metadata: digest, gateway version, linked TLS library."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Any

from pq_gateway_harness.docker.runner import Docker

TLS_LIBRARIES = ("AWS-LC", "BoringSSL", "LibreSSL", "wolfSSL", "OpenSSL")


@dataclass
class ImageInfo:
    ref: str
    gateway: str
    present: bool
    id: str | None = None
    repo_digests: list[str] = field(default_factory=list)
    architecture: str | None = None
    os: str | None = None
    created: str | None = None
    gateway_version: str | None = None
    tls_library: dict[str, str | None] = field(
        default_factory=lambda: {"name": None, "version": None, "evidence": None}
    )
    version_output: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "ref": self.ref,
            "gateway": self.gateway,
            "id": self.id,
            "repo_digests": self.repo_digests,
            "architecture": self.architecture,
            "os": self.os,
            "created": self.created,
            "gateway_version": self.gateway_version,
            "tls_library": self.tls_library,
        }


def detect_tls_library(gateway: str, text: str) -> dict[str, str | None]:
    """Find the linked TLS library in 'nginx -V', 'openssl version' or 'haproxy -vv' output."""
    patterns = (
        [
            r"Running on (?:SSL library|OpenSSL|[\w-]+) version\s*:\s*([^\n]+)",
            r"Built with (?:SSL library|OpenSSL|[\w-]+) version\s*:\s*([^\n]+)",
        ]
        if gateway == "haproxy"
        else [
            r"running with (OpenSSL [^)\n]+)",
            r"built with (OpenSSL [^(\n]+?)\s*(?:\(|\n|$)",
            r"^(OpenSSL [^\n(]+)",
        ]
    )
    for pattern in patterns:
        match = re.search(pattern, text, re.M | re.I)
        if not match:
            continue
        evidence = match.group(1).strip()
        for name in TLS_LIBRARIES:
            if name.lower() in evidence.lower():
                version = re.search(r"(\d+\.\d+(?:\.\d+)?[a-z]?)", evidence)
                return {
                    "name": name,
                    "version": version.group(1) if version else None,
                    "evidence": evidence,
                }
    if gateway == "haproxy" and re.search(r"\+OPENSSL_AWSLC", text):
        return {"name": "AWS-LC", "version": None, "evidence": "+OPENSSL_AWSLC in haproxy -vv"}
    return {"name": None, "version": None, "evidence": None}


def parse_gateway_version(gateway: str, text: str) -> str | None:
    if gateway == "nginx":
        m = re.search(r"nginx version:\s*nginx/([\w.\-]+)", text)
    else:
        m = re.search(r"HAProxy version\s+([\w.\-]+)", text)
    return m.group(1) if m else None


def inspect_image(docker: Docker, gateway_name: str, ref: str, gateway: Any) -> ImageInfo:
    info = ImageInfo(ref=ref, gateway=gateway_name, present=False)
    done = docker.run(["inspect", "--type", "image", ref])
    if done.returncode != 0:
        return info
    meta = json.loads(done.stdout)[0]
    info.present = True
    info.id = meta.get("Id")
    info.repo_digests = meta.get("RepoDigests") or []
    info.architecture = meta.get("Architecture")
    info.os = meta.get("Os")
    info.created = meta.get("Created")
    chunks: list[str] = []
    for cmd in gateway.version_cmds():
        out = docker.run(["run", "--rm", "--network", "none", "--entrypoint", cmd[0], ref, *cmd[1:]])
        chunks.append(out.stdout + out.stderr)
    info.version_output = "\n".join(chunks)
    info.gateway_version = parse_gateway_version(gateway_name, info.version_output)
    info.tls_library = detect_tls_library(gateway_name, info.version_output)
    return info
