"""Client-profile registry: loads the declarative definitions shipped with the package, plus any
directories the user adds. Adding a profile means adding a YAML file; no code changes."""

from __future__ import annotations

from importlib import resources
from pathlib import Path

import yaml

from pq_gateway_harness.clients.spec import ClientProfile, ProfileError, parse_profile

DEFAULT_PROFILES = ["pq-only", "browser-like", "classical-only", "tls12-only", "legacy"]


def _load_dir(directory: Path) -> dict[str, ClientProfile]:
    found: dict[str, ClientProfile] = {}
    for path in sorted(list(directory.glob("*.yaml")) + list(directory.glob("*.yml"))):
        try:
            doc = yaml.safe_load(path.read_text("utf-8"))
        except yaml.YAMLError as exc:
            raise ProfileError(f"{path}: not valid YAML: {exc}") from exc
        profile = parse_profile(doc, str(path))
        if profile.id in found:
            raise ProfileError(f"{path}: duplicate profile id {profile.id!r}")
        found[profile.id] = profile
    return found


def builtin_profiles() -> dict[str, ClientProfile]:
    with resources.as_file(resources.files("pq_gateway_harness.clients") / "definitions") as directory:
        return _load_dir(Path(directory))


def load_profiles(extra_dirs: list[Path] | None = None) -> dict[str, ClientProfile]:
    """Built-in profiles, then user directories. A user profile may not reuse a built-in id."""
    profiles = builtin_profiles()
    for directory in extra_dirs or []:
        if not directory.is_dir():
            raise ProfileError(f"profile directory not found: {directory}")
        for pid, profile in _load_dir(directory).items():
            if pid in profiles:
                raise ProfileError(f"{directory}: profile id {pid!r} is already defined; choose another id")
            profiles[pid] = profile
    return profiles


PROFILES: dict[str, ClientProfile] = builtin_profiles()


def get_profile(name: str, registry: dict[str, ClientProfile] | None = None) -> ClientProfile:
    reg = registry if registry is not None else PROFILES
    try:
        return reg[name]
    except KeyError:
        raise ValueError(f"unknown client profile {name!r}; known: {', '.join(reg)}") from None
