"""`diagnose`: measure, per image, the facts the harness would otherwise have to assume."""

from __future__ import annotations

import tempfile
from pathlib import Path
from typing import Any

from pq_gateway_harness.docker.images import inspect_image
from pq_gateway_harness.docker.runner import Docker
from pq_gateway_harness.docker.session import Harness
from pq_gateway_harness.gateways.registry import gateway_of_image, get_gateway
from pq_gateway_harness.orchestrate import capability_probe

HAPROXY_PATHS = [
    "/usr/local/etc/haproxy/errors/400.http",
    "/etc/haproxy/errors/400.http",
    "/run/haproxy",
    "/var/run/haproxy",
    "/var/lib/haproxy",
    "/usr/local/etc/haproxy",
]
NGINX_PATHS = [
    "/etc/nginx/nginx.conf",
    "/etc/nginx/mime.types",
    "/etc/nginx/conf.d",
    "/var/log/nginx",
]

HAPROXY_KEYWORDS = ["ssl-default-bind-curves", "ssl-default-server-curves"]


def _paths(docker: Docker, ref: str, paths: list[str]) -> dict[str, bool]:
    script = "for p in " + " ".join(paths) + '; do [ -e "$p" ] && echo "present $p" || echo "absent $p"; done'
    out = docker.run(["run", "--rm", "--network", "none", "--entrypoint", "sh", ref, "-c", script])
    return {
        line.split(" ", 1)[1]: line.startswith("present") for line in out.stdout.splitlines() if " " in line
    }


def _haproxy_keyword(docker: Docker, ref: str, keyword: str, scratch: Path) -> dict[str, Any]:
    cfg = scratch / f"{keyword}.cfg"
    cfg.write_text(
        f"global\n    {keyword} X25519:P-256\ndefaults\n    mode http\n    timeout connect 5s\n"
        "    timeout client 5s\n    timeout server 5s\nfrontend f\n    bind :8080\n"
        "    http-request return status 200\n",
        "utf-8",
    )
    out = docker.run(
        [
            "run",
            "--rm",
            "--network",
            "none",
            "-v",
            f"{cfg}:/t.cfg:ro",
            "--entrypoint",
            "haproxy",
            ref,
            "-c",
            "-f",
            "/t.cfg",
        ]
    )
    text = (out.stdout + out.stderr).strip()
    errors = [ln for ln in text.splitlines() if "[ALERT]" in ln]
    return {
        "keyword": keyword,
        "accepted": out.returncode == 0,
        "exit_code": out.returncode,
        "exact_error": errors[0] if errors else None,
    }


def diagnose(docker: Docker, client_image: str, refs: list[str]) -> list[dict[str, Any]]:
    report: list[dict[str, Any]] = []
    with tempfile.TemporaryDirectory() as tmp:
        run_dir = Path(tmp)
        harness = Harness(docker, client_image, run_dir, 60, run_dir / "work" / "certs")
        harness.make_certs()
        for ref in refs:
            gateway_name, image = gateway_of_image(ref)
            info = inspect_image(docker, gateway_name, image, get_gateway(gateway_name))
            item: dict[str, Any] = {
                "image": image,
                "gateway": gateway_name,
                "present": info.present,
            }
            if info.present:
                item.update(
                    gateway_version=info.gateway_version,
                    tls_library=info.tls_library,
                    digest=(info.repo_digests or [info.id or ""])[0],
                    architecture=info.architecture,
                )
                item["paths"] = _paths(
                    docker, image, HAPROXY_PATHS if gateway_name == "haproxy" else NGINX_PATHS
                )
                if gateway_name == "haproxy":
                    item["directives"] = [
                        _haproxy_keyword(docker, image, k, run_dir) for k in HAPROXY_KEYWORDS
                    ]
                item["pq_capability"] = capability_probe(harness, info, run_dir)
            report.append(item)
    return report
