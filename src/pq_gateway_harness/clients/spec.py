"""Declarative client profiles (schema version 1).

A profile declares what a client *offers*. The harness turns that declaration into an
`openssl s_client` command and then checks the ClientHello that was actually sent against it, so a
profile can never silently offer something other than what it says.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

from pq_gateway_harness.gateways.base import is_pq_group

SCHEMA_VERSION = 1
SOURCES = ("generated-profile",)  # "recorded-clienthello" is reserved: see docs/roadmap.md
TLS_VERSIONS = {"TLS1.2": "TLSv1.2", "TLS1.3": "TLSv1.3"}
_ID = re.compile(r"^[a-z][a-z0-9]*(-[a-z0-9]+)*$")
_GROUP = re.compile(r"^[A-Za-z0-9_-]+$")
_CIPHER = re.compile(r"^[A-Za-z0-9_+-]+$")
_ALPN = re.compile(r"^[A-Za-z0-9./-]+$")
_KEYS = {
    "schema_version", "id", "version", "source", "description", "tls_versions", "groups",
    "key_shares", "alpn", "tls13_ciphersuites", "tls12_ciphers", "server_name",
}  # fmt: skip


class ProfileError(ValueError):
    """A profile definition is invalid. The message names the profile and the field."""


@dataclass(frozen=True)
class ClientProfile:
    id: str
    version: int
    source: str
    description: str
    tls_versions: tuple[str, ...]  # "TLS1.2" / "TLS1.3", as written in the definition
    groups: tuple[str, ...]  # in offer order
    key_shares: tuple[str, ...] = ()  # groups sent with a key share in the first ClientHello
    alpn: tuple[str, ...] = ()
    tls13_ciphersuites: tuple[str, ...] = ()
    tls12_ciphers: tuple[str, ...] = ()
    server_name: str | None = None
    definition: dict[str, Any] = field(default_factory=dict, compare=False)

    @property
    def name(self) -> str:  # historical alias used across the code base
        return self.id

    @property
    def offers_pq(self) -> bool:
        return any(is_pq_group(g) for g in self.groups)

    @property
    def offers_tls13(self) -> bool:
        return "TLS1.3" in self.tls_versions

    @property
    def offered_tls_versions(self) -> list[str]:
        return [TLS_VERSIONS[v] for v in self.tls_versions]

    def argv(self) -> list[str]:
        """The `openssl s_client` arguments that realise this offer."""
        low, high = TLS_VERSIONS[min(self.tls_versions)], TLS_VERSIONS[max(self.tls_versions)]
        args = ["-min_protocol", low, "-max_protocol", high]
        if self.groups:
            shares = set(self.key_shares if self.offers_tls13 else ())
            args += ["-groups", ":".join(("*" if g in shares else "") + g for g in self.groups)]
        if self.alpn:
            args += ["-alpn", ",".join(self.alpn)]
        if self.tls13_ciphersuites:
            args += ["-ciphersuites", ":".join(self.tls13_ciphersuites)]
        if self.tls12_ciphers:
            args += ["-cipher", ":".join(self.tls12_ciphers)]
        if self.server_name:
            args += ["-servername", self.server_name]
        return args

    def offer(self) -> dict[str, Any]:
        """The exact offer, as stored in the result bundle."""
        return {
            "profile_id": self.id,
            "profile_version": self.version,
            "source": self.source,
            "tls_versions": self.offered_tls_versions,
            "groups": list(self.groups),
            "key_shares": list(self.key_shares) if self.offers_tls13 else [],
            "alpn": list(self.alpn),
            "tls13_ciphersuites": list(self.tls13_ciphersuites),
            "tls12_ciphers": list(self.tls12_ciphers),
            "server_name": self.server_name,
            "argv": self.argv(),
        }


def _strings(doc: dict[str, Any], key: str, who: str, pattern: re.Pattern[str]) -> tuple[str, ...]:
    value = doc.get(key, [])
    if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
        raise ProfileError(f"{who}: {key} must be a list of strings")
    bad = [v for v in value if not pattern.match(v)]
    if bad:
        raise ProfileError(f"{who}: {key} has invalid entries {bad}")
    if len(set(value)) != len(value):
        raise ProfileError(f"{who}: {key} contains duplicates")
    return tuple(value)


def parse_profile(doc: Any, origin: str = "profile") -> ClientProfile:
    if not isinstance(doc, dict):
        raise ProfileError(f"{origin}: a profile must be a mapping")
    who = f"{origin} ({doc.get('id', '?')})"
    unknown = sorted(set(doc) - _KEYS)
    if unknown:
        raise ProfileError(f"{who}: unknown keys {unknown}; allowed: {sorted(_KEYS)}")
    if doc.get("schema_version") != SCHEMA_VERSION:
        raise ProfileError(
            f"{who}: schema_version must be {SCHEMA_VERSION}, got {doc.get('schema_version')!r}"
        )
    pid = doc.get("id")
    if not isinstance(pid, str) or not _ID.match(pid):
        raise ProfileError(f"{who}: id must be lower-case kebab-case, got {pid!r}")
    version = doc.get("version")
    if not isinstance(version, int) or isinstance(version, bool) or version < 1:
        raise ProfileError(f"{who}: version must be a positive integer")
    source = doc.get("source", "generated-profile")
    if source == "recorded-clienthello":
        raise ProfileError(
            f"{who}: source 'recorded-clienthello' is not implemented yet (see docs/roadmap.md)"
        )
    if source not in SOURCES:
        raise ProfileError(f"{who}: source must be one of {list(SOURCES)}")
    description = doc.get("description")
    if not isinstance(description, str) or not description.strip():
        raise ProfileError(f"{who}: description is required")
    versions = doc.get("tls_versions")
    if not isinstance(versions, list) or not versions or not all(v in TLS_VERSIONS for v in versions):
        raise ProfileError(f"{who}: tls_versions must be a non-empty list drawn from {sorted(TLS_VERSIONS)}")
    if len(set(versions)) != len(versions):
        raise ProfileError(f"{who}: tls_versions contains duplicates")
    groups = _strings(doc, "groups", who, _GROUP)
    shares = _strings(doc, "key_shares", who, _GROUP)
    if "TLS1.3" in versions and not groups:
        raise ProfileError(f"{who}: a TLS 1.3 profile must list groups")
    stray = [g for g in shares if g not in groups]
    if stray:
        raise ProfileError(f"{who}: key_shares {stray} are not in groups")
    if "TLS1.3" in versions and groups and not shares:
        shares = (groups[0],)  # default: one key share, for the first group
    name = doc.get("server_name")
    if name is not None and not (isinstance(name, str) and re.match(r"^[A-Za-z0-9.-]+$", name)):
        raise ProfileError(f"{who}: server_name must be a host name")
    return ClientProfile(
        id=pid, version=version, source=source, description=description.strip(),
        tls_versions=tuple(sorted(versions)), groups=groups, key_shares=shares,
        alpn=_strings(doc, "alpn", who, _ALPN),
        tls13_ciphersuites=_strings(doc, "tls13_ciphersuites", who, _CIPHER),
        tls12_ciphers=_strings(doc, "tls12_ciphers", who, _CIPHER),
        server_name=name, definition=dict(doc),
    )  # fmt: skip
