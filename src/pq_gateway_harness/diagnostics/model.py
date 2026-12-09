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

# The reported `owner` vocabulary. The internal `responsibility` names stay descriptive; this maps them.
OWNERS = ("CONFIG", "PACKAGING_DIVERGENCE", "ENVIRONMENT", "TLS_LIBRARY", "UNKNOWN")
OWNER_OF = {
    "CONFIG_ERROR": "CONFIG",
    "IMAGE_PACKAGING_DIVERGENCE": "PACKAGING_DIVERGENCE",
    "ENVIRONMENT_LIMITATION": "ENVIRONMENT",
    "TLS_LIBRARY_CAPABILITY_LIMITATION": "TLS_LIBRARY",
    "TEST_ENVIRONMENT_ERROR": "ENVIRONMENT",
    "UNKNOWN": "UNKNOWN",
}


def measured_lines(evidence: list[dict[str, Any]]) -> list[str]:
    """One human line per measurement the diagnosis rests on (image probes, recorded facts, capability)."""
    out: list[str] = []
    for e in evidence:
        kind = e["kind"]
        if kind == "image_probe":
            out.append(f"{e['claim']} (exit {e['exit_code']})")
        elif kind == "recorded_measurement" and "keyword" in e:
            acc, rej = ", ".join(e["accepted"]) or "none", ", ".join(e["rejected"]) or "none"
            out.append(f"keyword {e['keyword']}: accepted on {acc}; rejected on {rej}")
        elif kind == "recorded_measurement":
            out.append(f"{e['fact']} in {e['image']} ({e['digest']}), recorded {e['measured_utc']}")
        elif kind == "official_status":
            out.append(e["claim"])
        elif kind == "capability_probe":
            out.append(f"capability probe: capable={e['capable']} ({e.get('evidence')})")
    return out


@dataclass
class Diagnostic:
    key: str  # run key, e.g. "haproxy-07.haproxy-1333a4043a1e.baseline"
    gateway: str
    phase: str | None
    image: dict[str, Any]  # ref, digest, official_status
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
        doc = asdict(self)
        doc["owner"] = OWNER_OF[doc.pop("responsibility")]
        doc["pattern_category"] = doc.pop("legacy_category")
        doc["stderr_path"] = next((e["path"] for e in self.evidence if e["kind"] == "gateway_output"), None)
        doc["measured"] = measured_lines(self.evidence)
        return doc

    @property
    def headline(self) -> str:
        return f"{self.responsibility} {self.confidence}"
