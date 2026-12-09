"""Make a copy of a results bundle that is safer to share.

Removes config text and mutated configs, and masks host names, IP addresses and absolute paths
in logs and the manifest. This is a best-effort filter, not a guarantee: read the output before
you share it. See docs/privacy.md.
"""

from __future__ import annotations

import json
import re
import shutil
from collections.abc import Callable
from pathlib import Path
from typing import Any

PATTERNS = [
    (re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b"), "<ip>"),
    (re.compile(r"\b(?:[0-9a-fA-F]{1,4}:){3,}[0-9a-fA-F]{1,4}\b"), "<ip6>"),
    (
        re.compile(r"\b(?:[A-Za-z0-9-]+\.)+(?:com|net|org|io|dev|internal|local|corp|lan|test|example)\b"),
        "<host>",
    ),
    (re.compile(r"/(?:Users|home)/[^\s\"']+"), "<path>"),
]
KEEP_HOSTS = {"app.test"}  # the harness's own fixed server name


def _keeping(replacement: str) -> Callable[[re.Match[str]], str]:
    def replace(match: re.Match[str]) -> str:
        return match.group(0) if match.group(0) in KEEP_HOSTS else replacement

    return replace


def scrub(text: str) -> str:
    for pattern, replacement in PATTERNS:
        text = pattern.sub(_keeping(replacement), text)
    return text


def redact_bundle(source: Path, destination: Path | None = None) -> Path:
    destination = destination or source.with_name(source.name + "-redacted")
    if destination.exists():
        raise FileExistsError(f"{destination} already exists")
    shutil.copytree(source, destination)
    for folder in ("configs",):
        shutil.rmtree(destination / folder, ignore_errors=True)
    for path in (destination / "mutations").glob("*"):
        if path.suffix in (".conf", ".cfg"):
            path.unlink()
    for folder in ("logs", "clients", "mutations", "verdicts", "images"):
        for path in (destination / folder).glob("**/*"):
            if path.is_file():
                path.write_text(scrub(path.read_text("utf-8", "replace")), "utf-8")
    manifest_path = destination / "manifest.json"
    doc: dict[str, Any] = json.loads(manifest_path.read_text("utf-8"))
    doc["run"]["redacted"] = True
    for config in doc["configs"]:
        config["path"] = f"<redacted>/{Path(config['path']).name}"
        config["notes"] = None
    for result in doc["results"]:
        for m in result["mutations"]:
            m["config_path"] = None
    text = scrub(json.dumps(doc, indent=2))
    manifest_path.write_text(text + "\n", "utf-8")
    summary = destination / "summary.md"
    if summary.exists():
        summary.write_text(scrub(summary.read_text("utf-8")), "utf-8")
    return destination
