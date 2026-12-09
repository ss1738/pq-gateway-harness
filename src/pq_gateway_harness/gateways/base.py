"""Gateway abstraction: everything that differs between nginx and HAProxy."""

from __future__ import annotations

import re
from abc import ABC, abstractmethod
from dataclasses import dataclass

# Substrings that identify a post-quantum (ML-KEM / Kyber) hybrid key-exchange group name.
PQ_MARKERS = ("mlkem", "kyber")


def is_pq_group(name: str) -> bool:
    lowered = name.lower()
    return any(marker in lowered for marker in PQ_MARKERS)


def split_groups(value: str) -> list[str]:
    return [g for g in value.strip().split(":") if g]


def strip_comments(text: str) -> str:
    """Remove '#' comments line by line. Good enough for port/path discovery, not a parser."""
    return "\n".join(line.split("#", 1)[0] for line in text.splitlines())


TEMPLATE_MARKERS = [
    (re.compile(r"\{\{|\{%"), "Jinja/Go template markers ({{ ... }} or {% ... %})"),
    (re.compile(r"<%"), "ERB template markers (<% ... %>)"),
    (re.compile(r"\$\{[A-Za-z_][A-Za-z0-9_]*\}"), "shell-style ${VAR} placeholders"),
    (re.compile(r"@[A-Z][A-Z0-9_]{2,}@"), "autoconf-style @VAR@ placeholders"),
    (re.compile(r"%\([a-z_]+\)s"), "Python %(name)s placeholders"),
]


def template_marker(text: str) -> str | None:
    """Return a description of the first unrendered-template marker found, if any."""
    for pattern, description in TEMPLATE_MARKERS:
        if pattern.search(text):
            return description
    return None


@dataclass(frozen=True)
class CertRef:
    path: str
    kind: str  # "crt", "key" or "pem" (certificate+key in one file)


class Gateway(ABC):
    name: str
    config_path: str  # where the config is mounted in the container
    config_suffixes: tuple[str, ...]
    classical_groups: str  # a valid classical-only group list for this gateway
    pq_group: str = "X25519MLKEM768"

    @abstractmethod
    def check_cmd(self) -> list[str]: ...

    @abstractmethod
    def run_cmd(self, text: str) -> list[str]: ...

    @abstractmethod
    def version_cmds(self) -> list[list[str]]: ...

    @abstractmethod
    def tls_ports(self, text: str) -> list[int]: ...

    @abstractmethod
    def cert_refs(self, text: str) -> list[CertRef]: ...

    @abstractmethod
    def group_lists(self, text: str) -> list[str]:
        """Return every explicit key-exchange group list found in the config."""

    @abstractmethod
    def looks_like_full_config(self, text: str) -> bool: ...

    @abstractmethod
    def capability_probe_config(self, port: int) -> str:
        """A minimal config that explicitly requests the hybrid group, for the image probe."""

    def referenced_groups(self, text: str) -> list[str]:
        out: list[str] = []
        for value in self.group_lists(text):
            out.extend(split_groups(value))
        return out
