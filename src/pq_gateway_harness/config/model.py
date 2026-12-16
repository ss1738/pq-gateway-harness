"""Data model for a config under test."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path


@dataclass(frozen=True)
class OriginTarget:
    """The upstream TLS listener an edge config proxies to. Tested only when named."""

    path: Path
    gateway: str
    sha256: str
    text: str
    port: int | None = None
    image: str | None = None


@dataclass(frozen=True)
class ConfigEntry:
    id: str  # manifest id, or "<gateway>-<sha256[:12]>"
    content_id: str  # always "<gateway>-<sha256[:12]>"
    path: Path
    gateway: str
    sha256: str
    text: str
    label: str | None = None
    source: str | None = None
    license: str | None = None
    notes: str | None = None
    port: int | None = None
    add_hosts: tuple[str, ...] = ()  # "name" or "name:ip"; resolved to 127.0.0.1 by default
    mounts: tuple[str, ...] = ()  # "host_path:container_path[:ro]", host path relative to manifest
    tmpfs: tuple[str, ...] = ()  # container paths to mount as tmpfs (e.g. /run/haproxy)
    provision_certs: bool = False  # mount the throwaway certificate at every referenced path
    origin: OriginTarget | None = None
    discovery_notes: tuple[str, ...] = field(default=())
