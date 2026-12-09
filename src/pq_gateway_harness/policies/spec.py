"""Declarative policy files (schema version 1)."""

from __future__ import annotations

import re
from dataclasses import dataclass
from importlib import resources
from pathlib import Path
from typing import Any

import yaml

SCHEMA_VERSION = 1
_ID = re.compile(r"^[a-z][a-z0-9]*(-[a-z0-9]+)*$")
_GROUP = re.compile(r"^[A-Za-z0-9_-]+$")
_KEYS = {"schema_version", "id", "version", "description", "profiles", "accept_groups"}

# Draft-era hybrid groups that were superseded by the final ML-KEM codepoints. Names as OpenSSL and
# the IANA TLS Supported Groups registry spell them; the codepoints are 0x6399 and 0x639A.
OBSOLETE_GROUPS = {"x25519kyber768draft00": "0x6399", "secp256r1kyber768draft00": "0x639a"}


class PolicyError(ValueError):
    """A policy definition is invalid. The message names the policy and the field."""


@dataclass(frozen=True)
class Policy:
    id: str
    version: int
    description: str
    profiles: tuple[str, ...]  # client profiles whose baseline handshake is evaluated
    accept_groups: tuple[str, ...]  # the handshake matches if it negotiated one of these

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "version": self.version,
            "description": self.description,
            "profiles": list(self.profiles),
            "accept_groups": list(self.accept_groups),
        }


def _names(doc: dict[str, Any], key: str, who: str, pattern: re.Pattern[str]) -> tuple[str, ...]:
    value = doc.get(key)
    if not isinstance(value, list) or not value or not all(isinstance(v, str) for v in value):
        raise PolicyError(f"{who}: {key} must be a non-empty list of strings")
    bad = [v for v in value if not pattern.match(v)]
    if bad or len(set(value)) != len(value):
        raise PolicyError(f"{who}: {key} has invalid or duplicate entries {bad or value}")
    return tuple(value)


def parse_policy(doc: Any, origin: str = "policy") -> Policy:
    if not isinstance(doc, dict):
        raise PolicyError(f"{origin}: a policy must be a mapping")
    who = f"{origin} ({doc.get('id', '?')})"
    unknown = sorted(set(doc) - _KEYS)
    if unknown:
        raise PolicyError(f"{who}: unknown keys {unknown}; allowed: {sorted(_KEYS)}")
    if doc.get("schema_version") != SCHEMA_VERSION:
        raise PolicyError(
            f"{who}: schema_version must be {SCHEMA_VERSION}, got {doc.get('schema_version')!r}"
        )
    pid = doc.get("id")
    if not isinstance(pid, str) or not _ID.match(pid):
        raise PolicyError(f"{who}: id must be lower-case kebab-case, got {pid!r}")
    version = doc.get("version")
    if not isinstance(version, int) or isinstance(version, bool) or version < 1:
        raise PolicyError(f"{who}: version must be a positive integer")
    description = doc.get("description")
    if not isinstance(description, str) or not description.strip():
        raise PolicyError(f"{who}: description is required")
    profiles = _names(doc, "profiles", who, _ID)
    groups = _names(doc, "accept_groups", who, _GROUP)
    obsolete = [g for g in groups if g.lower() in OBSOLETE_GROUPS]
    if obsolete:
        raise PolicyError(f"{who}: accept_groups lists obsolete draft group(s) {obsolete}")
    return Policy(pid, version, description.strip(), profiles, groups)


def _load_dir(directory: Path) -> dict[str, Policy]:
    found: dict[str, Policy] = {}
    for path in sorted(list(directory.glob("*.yaml")) + list(directory.glob("*.yml"))):
        try:
            doc = yaml.safe_load(path.read_text("utf-8"))
        except yaml.YAMLError as exc:
            raise PolicyError(f"{path}: not valid YAML: {exc}") from exc
        policy = parse_policy(doc, str(path))
        if policy.id in found:
            raise PolicyError(f"{path}: duplicate policy id {policy.id!r}")
        found[policy.id] = policy
    return found


def builtin_policies() -> dict[str, Policy]:
    with resources.as_file(resources.files("pq_gateway_harness.policies") / "definitions") as directory:
        return _load_dir(Path(directory))


def load_policies(extra_dirs: list[Path] | None = None) -> dict[str, Policy]:
    """Built-in policies, then user directories. A user policy may not reuse a built-in id."""
    policies = builtin_policies()
    for directory in extra_dirs or []:
        if not directory.is_dir():
            raise PolicyError(f"policy directory not found: {directory}")
        for pid, policy in _load_dir(directory).items():
            if pid in policies:
                raise PolicyError(f"{directory}: policy id {pid!r} is already defined; choose another id")
            policies[pid] = policy
    return policies
