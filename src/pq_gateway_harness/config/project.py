"""Project settings from .pq-gateway-harness.yaml, overridden by CLI flags."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

PROJECT_FILE = ".pq-gateway-harness.yaml"
DEFAULT_CLIENT_IMAGE = "pqgh-client:0.1"

DEFAULT_TEMPLATE = """\
images:
  nginx:
    - nginx:1.29
  haproxy:
    - haproxy:3.2

clients:
  - pq-only
  - browser-like
  - classical-only

mutations:
  - hybrid-removal

output_dir: results
offline: true
timeout_seconds: 60
"""


@dataclass
class Settings:
    images: dict[str, list[str]] = field(default_factory=dict)
    clients: list[str] = field(default_factory=list)
    policies: list[str] = field(default_factory=list)
    policy_dirs: list[str] = field(default_factory=list)
    mutations: list[str] = field(default_factory=list)
    output_dir: str = "results"
    offline: bool = True
    timeout_seconds: int = 60
    client_image: str = DEFAULT_CLIENT_IMAGE
    profile_dirs: list[str] = field(default_factory=list)  # extra client-profile directories

    @classmethod
    def load(cls, path: Path | None = None) -> Settings:
        path = path or Path(PROJECT_FILE)
        if not path.is_file():
            return cls()
        doc: dict[str, Any] = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        unknown = set(doc) - {
            "images",
            "clients",
            "policies",
            "policy_dirs",
            "mutations",
            "output_dir",
            "offline",
            "timeout_seconds",
            "client_image",
            "profile_dirs",
        }
        if unknown:
            raise ValueError(f"{path}: unknown keys: {', '.join(sorted(unknown))}")
        return cls(
            images={k: list(v) for k, v in (doc.get("images") or {}).items()},
            clients=list(doc.get("clients") or []),
            policies=list(doc.get("policies") or []),
            policy_dirs=list(doc.get("policy_dirs") or []),
            mutations=list(doc.get("mutations") or []),
            output_dir=str(doc.get("output_dir", "results")),
            offline=bool(doc.get("offline", True)),
            timeout_seconds=int(doc.get("timeout_seconds", 60)),
            client_image=str(doc.get("client_image", DEFAULT_CLIENT_IMAGE)),
            profile_dirs=[str(p) for p in doc.get("profile_dirs") or []],
        )
