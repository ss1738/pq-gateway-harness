"""Diagnostic data model.

A diagnosis has two levels, kept separate on purpose:

* `category`: WHAT failed (a missing file, an unknown directive, a TLS capability limit, ...).
* `responsibility`: WHOSE issue it is (the config, the image's packaging, the runtime environment,
  the TLS library). The same category can have different responsibilities: a missing errorfile is a
  packaging divergence on a custom image that lacks what the official image ships, and an
  environment/portability limitation when the official image lacks the path too.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any

CATEGORIES = (
    "CONFIG_ERROR",
    "MISSING_FILE",
    "MISSING_CERTIFICATE_OR_KEY",
    "MISSING_DHPARAM",
    "MISSING_LUA_FILE_OR_MODULE",
    "MISSING_ERRORFILE",
    "UNKNOWN_DIRECTIVE",
    "UNSUPPORTED_MODULE",
    "MISSING_RUNTIME_DIRECTORY",
    "UNIX_SOCKET_PERMISSION",
    "PORT_BIND_FAILURE",
    "INVALID_TEMPLATE_OR_UNRENDERED_VARIABLE",
    "TLS_LIBRARY_CAPABILITY_LIMITATION",
    "IMAGE_PACKAGING_DIVERGENCE",
    "TEST_ENVIRONMENT_ERROR",
    "UNKNOWN_STARTUP_FAILURE",
)

RESPONSIBILITIES = (
    "CONFIG_ERROR",
    "IMAGE_PACKAGING_DIVERGENCE",
    "ENVIRONMENT_LIMITATION",
    "TLS_LIBRARY_CAPABILITY_LIMITATION",
    "TEST_ENVIRONMENT_ERROR",
    "UNKNOWN",
)

CONFIDENCE_LEVELS = ("HIGH", "MEDIUM", "LOW")


@dataclass
class Diagnostic:
    key: str  # run key, e.g. "haproxy-07.haproxy-1333a4043a1e.baseline"
    gateway: str
    phase: str | None
    image: dict[str, Any]  # ref, digest, official_by_name
    gateway_version: str | None
    tls_library: dict[str, Any]
    config: dict[str, Any]  # id, sha256, bundle_path
    category: str
    responsibility: str
    confidence: str
    confidence_reason: str
    subject: str | None  # the missing path, unknown directive, rejected group, ...
    explanation: str
    suggested_action: str
    expected_in_official_image: dict[str, str]  # status: yes | no | unknown | not_applicable
    error_lines: list[dict[str, Any]] = field(default_factory=list)
    location: dict[str, Any] | None = None  # file, line, directive, text, source
    verified: list[str] = field(default_factory=list)  # conditions that were checked, not assumed
    evidence: list[dict[str, Any]] = field(default_factory=list)
    legacy_category: str | None = None  # the pattern-layer category (docker/classify.py)
    knowledge_version: int | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @property
    def headline(self) -> str:
        return f"{self.responsibility} {self.confidence}"
