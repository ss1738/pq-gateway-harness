"""Where a result bundle came from: enough to know whether two runs are comparable.

Everything here is observed at run time (git, uname, docker info, image output). Nothing is
filled in from defaults: a field that could not be read is null, not guessed.
"""

from __future__ import annotations

import hashlib
import json
import platform
import re
import subprocess
from pathlib import Path
from typing import Any

from pq_gateway_harness import __version__
from pq_gateway_harness.docker.images import ImageInfo
from pq_gateway_harness.docker.runner import Docker

ENVIRONMENT_SCHEMA_VERSION = "1.0"
RESULT_SCHEMA_VERSION = "1.4"
PACKAGE_DIR = Path(__file__).resolve().parent


def _git(args: list[str], cwd: Path) -> str | None:
    try:
        done = subprocess.run(["git", *args], cwd=cwd, capture_output=True, text=True, timeout=20)
    except (OSError, subprocess.TimeoutExpired):
        return None
    return done.stdout if done.returncode == 0 else None


def git_state(root: Path = PACKAGE_DIR) -> dict[str, Any]:
    """Commit and working-tree state of the harness itself.

    `diff_sha256` hashes the tracked-file diff against HEAD plus the names of untracked files, so
    two runs from the same dirty tree can be told apart from runs of a different dirty tree.
    """
    top = _git(["rev-parse", "--show-toplevel"], root)
    if top is None:
        return {"available": False, "commit": None, "dirty": None, "diff_sha256": None, "untracked": []}
    repo = Path(top.strip())
    commit = (_git(["rev-parse", "HEAD"], repo) or "").strip() or None
    status = _git(["status", "--porcelain"], repo)
    diff = _git(["diff", "HEAD"], repo) or ""
    untracked = sorted(ln[3:] for ln in (status or "").splitlines() if ln.startswith("??"))
    dirty = bool(status and status.strip())
    digest = hashlib.sha256((diff + "\0" + "\n".join(untracked)).encode()).hexdigest() if dirty else None
    return {
        "available": True,
        "commit": commit,
        "dirty": dirty,
        "diff_sha256": digest,
        "untracked": untracked,
    }


def mutation_registry(mutations: list[Any]) -> dict[str, Any]:
    from pq_gateway_harness.mutations import catalog

    source = Path(catalog.__file__).read_bytes()
    return {
        "ids": sorted(m.id for m in mutations),
        "catalog_sha256": hashlib.sha256(source).hexdigest(),
        "catalog_path": "pq_gateway_harness/mutations/catalog.py",
    }


def build_flags(gateway: str, version_output: str) -> dict[str, Any]:
    """Build options as the gateway itself prints them (`nginx -V`, `haproxy -vv`)."""
    if gateway == "nginx":
        m = re.search(r"configure arguments:\s*(.+)", version_output)
        return {"source": "nginx -V", "text": m.group(1).strip() if m else None}
    m = re.search(r"Build options\s*:\s*\n(.*?)(?:\n\n|\Z)", version_output, re.S)
    return {"source": "haproxy -vv", "text": " ".join(m.group(1).split()) if m else None}


def docker_environment(docker: Docker) -> dict[str, Any]:
    out = docker.run(["info", "--format", "{{json .}}"])
    info: dict[str, Any] = {}
    if out.returncode == 0:
        try:
            info = json.loads(out.stdout)
        except ValueError:
            info = {}
    versions = docker.versions()
    driver_status = {k: v for k, v in (info.get("DriverStatus") or [])}
    return {
        "client_version": versions.get("client"),
        "server_version": versions.get("server"),
        "storage_driver": info.get("Driver"),
        "storage_driver_status": driver_status or None,
        "operating_system": info.get("OperatingSystem"),
        "kernel_version": info.get("KernelVersion"),
        "architecture": info.get("Architecture"),
    }


_NULL_REASONS = {
    "harness.git.commit": "the harness is not running from a git checkout",
    "harness.git.dirty": "the harness is not running from a git checkout",
    "harness.git.diff_sha256": "the working tree is clean, or the harness is not in a git checkout",
    "docker.storage_driver": "`docker info` did not report a storage driver",
    "docker.server_version": "`docker version` did not report a server version",
}


def null_reasons(doc: dict[str, Any]) -> dict[str, str]:
    """A reason for every null in the record, so nothing is omitted silently."""
    found: dict[str, str] = {}

    def walk(node: Any, path: str) -> None:
        if isinstance(node, dict):
            for key, value in node.items():
                walk(value, f"{path}.{key}" if path else key)
        elif isinstance(node, list):
            for i, value in enumerate(node):
                walk(value, f"{path}[{i}]")
        elif node is None:
            generic = re.sub(r"\[\d+\]", "", path)
            found[path] = _NULL_REASONS.get(generic, "the tool that supplies this value did not report it")

    walk(doc, "")
    return found


def build_environment(
    *,
    run_id: str,
    started_utc: str,
    docker: Docker,
    image_infos: dict[str, ImageInfo],
    capabilities: dict[str, dict[str, Any]],
    client_image: dict[str, Any],
    profiles: list[Any],
    mutations: list[Any],
) -> dict[str, Any]:
    images = []
    for ref, info in image_infos.items():
        images.append(
            {
                "ref": ref,
                "gateway": info.gateway,
                "digest": (info.repo_digests or [info.id or ""])[0] or None,
                "image_id": info.id,
                "gateway_version": info.gateway_version,
                "tls_library": info.tls_library,
                "build_flags": build_flags(info.gateway, info.version_output),
                "can_negotiate_hybrid": capabilities.get(ref, {}).get("capable"),
            }
        )
    record = {
        "environment_schema_version": ENVIRONMENT_SCHEMA_VERSION,
        "result_schema_version": RESULT_SCHEMA_VERSION,
        "run_id": run_id,
        "timestamp_utc": started_utc,
        "harness": {"version": __version__, "git": git_state()},
        "host": {
            "os": platform.system(),
            "os_release": platform.release(),
            "kernel": platform.version(),
            "platform": platform.platform(),
            "arch": platform.machine(),
            "python": platform.python_version(),
        },
        "docker": docker_environment(docker),
        "client_image": client_image,
        "images": images,
        "client_profiles": [{"id": p.id, "version": p.version, "source": p.source} for p in profiles],
        "mutation_registry": mutation_registry(mutations),
    }
    record["null_reasons"] = null_reasons(record)
    return record
