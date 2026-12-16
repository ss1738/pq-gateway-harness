"""Find configs, infer their gateway and give each a stable id."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml

from pq_gateway_harness.config.model import ConfigEntry, OriginTarget
from pq_gateway_harness.gateways.registry import GATEWAYS, infer_gateway
from pq_gateway_harness.utils.hashing import sha256_bytes

MANIFEST_NAMES = ("manifest.yaml", "manifest.yml")
CONFIG_SUFFIXES = {".conf", ".cfg"}


class DiscoveryError(Exception):
    pass


def _entry(
    path: Path, gateway: str, raw: dict[str, Any] | None, base: Path, notes: tuple[str, ...]
) -> ConfigEntry:
    data = path.read_bytes()
    digest = sha256_bytes(data)
    content_id = f"{gateway}-{digest[:12]}"
    raw = raw or {}

    def resolve_mount(spec: str) -> str:
        host, _, rest = spec.partition(":")
        return f"{(base / host).resolve()}:{rest}"

    return ConfigEntry(
        id=str(raw.get("id") or content_id),
        content_id=content_id,
        path=path,
        gateway=gateway,
        sha256=digest,
        text=data.decode("utf-8", "replace"),
        label=raw.get("label"),
        source=raw.get("source"),
        license=raw.get("license"),
        notes=raw.get("notes"),
        port=int(raw["port"]) if raw.get("port") else None,
        add_hosts=tuple(raw.get("add_hosts", ())),
        mounts=tuple(resolve_mount(m) for m in raw.get("mounts", ())),
        tmpfs=tuple(raw.get("tmpfs", ())),
        provision_certs=bool(raw.get("provision_certs", False)),
        origin=_origin(raw.get("origin"), base, path),
        discovery_notes=notes,
    )


def _origin(raw: Any, base: Path, owner: Path) -> OriginTarget | None:
    if raw in (None, False, ""):
        return None
    if not isinstance(raw, dict) or "path" not in raw:
        raise DiscoveryError(f"{owner}: origin needs a mapping with a 'path'")
    origin_path = (base / str(raw["path"])).resolve()
    if not origin_path.is_file():
        raise DiscoveryError(f"{owner}: origin path not found: {raw['path']}")
    text = origin_path.read_text("utf-8", "replace")
    gateway = raw.get("gateway") or infer_gateway(origin_path, text)
    if gateway not in GATEWAYS:
        raise DiscoveryError(
            f"{owner}: origin ({raw['path']}): cannot tell the gateway; "
            "set origin.gateway to nginx or haproxy"
        )
    data = origin_path.read_bytes()
    return OriginTarget(
        path=origin_path,
        gateway=str(gateway),
        sha256=sha256_bytes(data),
        text=text,
        port=int(raw["port"]) if raw.get("port") else None,
        image=str(raw["image"]) if raw.get("image") else None,
    )


def _load_manifest(path: Path) -> list[ConfigEntry]:
    doc = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    items = doc.get("configs")
    if not isinstance(items, list) or not items:
        raise DiscoveryError(f"{path}: expected a non-empty 'configs:' list")
    entries: list[ConfigEntry] = []
    for index, item in enumerate(items):
        if not isinstance(item, dict) or "path" not in item:
            raise DiscoveryError(f"{path}: configs[{index}] needs a 'path'")
        cfg_path = (path.parent / item["path"]).resolve()
        if not cfg_path.is_file():
            raise DiscoveryError(f"{path}: configs[{index}] path not found: {item['path']}")
        gateway = item.get("gateway") or infer_gateway(cfg_path, cfg_path.read_text("utf-8", "replace"))
        if gateway not in GATEWAYS:
            raise DiscoveryError(
                f"{path}: configs[{index}] ({item['path']}): cannot tell the gateway; "
                "set 'gateway: nginx' or 'gateway: haproxy'"
            )
        entries.append(_entry(cfg_path, gateway, item, path.parent, ()))
    return entries


def origin_paths(entries: list[ConfigEntry]) -> set[Path]:
    return {e.origin.path for e in entries if e.origin is not None}


def discover(inputs: list[Path], manifest: Path | None = None) -> list[ConfigEntry]:
    """Resolve files, directories and an optional manifest into config entries.

    A manifest (explicit, or manifest.yaml inside a given directory) takes precedence for the
    files it lists. Other files are included only if they look like complete gateway configs.
    """
    entries: list[ConfigEntry] = []
    seen: set[Path] = set()
    manifests: list[Path] = [manifest] if manifest else []
    files: list[Path] = []
    for item in inputs:
        if item.is_dir():
            manifests += [m for name in MANIFEST_NAMES if (m := item / name).is_file()]
            files += sorted(p for p in item.rglob("*") if p.suffix in CONFIG_SUFFIXES)
        elif item.is_file():
            if item.name in MANIFEST_NAMES:
                manifests.append(item)
            else:
                files.append(item)
        else:
            raise DiscoveryError(f"{item}: no such file or directory")

    for m in manifests:
        for entry in _load_manifest(m.resolve()):
            entries.append(entry)
            seen.add(entry.path)
            if entry.origin is not None:
                seen.add(entry.origin.path)

    for file in files:
        file = file.resolve()
        if file in seen:
            continue
        text = file.read_text("utf-8", "replace")
        gateway = infer_gateway(file, text)
        if gateway is None:
            continue  # not a complete gateway config (for example an included fragment)
        entries.append(_entry(file, gateway, None, file.parent, ()))
        seen.add(file)

    ids = [e.id for e in entries]
    duplicates = {i for i in ids if ids.count(i) > 1}
    if duplicates:
        raise DiscoveryError(f"duplicate config ids: {', '.join(sorted(duplicates))}")
    return entries
