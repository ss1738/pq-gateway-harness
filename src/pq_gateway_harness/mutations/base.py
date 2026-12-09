"""Mutation model: a controlled, reversible change to a copy of a config."""

from __future__ import annotations

import difflib
import re
from abc import ABC, abstractmethod
from collections.abc import Callable
from dataclasses import dataclass

from pq_gateway_harness.gateways.base import Gateway, split_groups
from pq_gateway_harness.tls.parse import ProbeOutcome


@dataclass
class MutationOutcome:
    applied: bool
    text: str | None  # the mutated config text, None when not applied
    note: str  # what was done, or why it could not be applied
    diff: str = ""
    shadowed: str | None = None  # why the change may not reach the effective setting (see shadow_reason)


@dataclass
class Detection:
    detected: bool
    reason: str


def unified_diff(before: str, after: str, name: str) -> str:
    return "".join(
        difflib.unified_diff(
            before.splitlines(keepends=True),
            after.splitlines(keepends=True),
            fromfile=f"{name} (original)",
            tofile=f"{name} (mutated)",
        )
    )


# ---- helpers shared by the group-list mutations -------------------------------------------

GroupFn = Callable[[list[str]], list[str]]


def transform_group_lists(gateway: Gateway, text: str, fn: GroupFn) -> tuple[str, int, int]:
    """Apply fn to every explicit group list. Returns (new text, lists found, lists changed)."""
    found = changed = 0
    lines = text.splitlines(keepends=True)
    for i, line in enumerate(lines):
        if line.lstrip().startswith("#"):
            continue
        if gateway.name == "nginx":

            def sub_nginx(match: re.Match[str]) -> str:
                nonlocal found, changed
                found += 1
                new = ":".join(fn(split_groups(match.group(2))))
                if new != match.group(2).strip():
                    changed += 1
                return f"{match.group(1)}{new}"

            # Not anchored to the start of the line: `server { ssl_ecdh_curve X25519; ... }` is valid too.
            lines[i] = re.sub(r"(\bssl_ecdh_curve\s+)([^;{}]+)(?=;)", sub_nginx, line)
        else:
            m = re.match(r"^(\s*ssl-default-bind-curves\s+)(\S+)(.*)$", line, re.S)
            if m:
                found += 1
                new = ":".join(fn(split_groups(m.group(2))))
                if new != m.group(2):
                    changed += 1
                    lines[i] = f"{m.group(1)}{new}{m.group(3)}"
                continue
            if re.match(r"^\s*bind\b", line):

                def sub(match: re.Match[str]) -> str:
                    nonlocal found, changed
                    found += 1
                    new = ":".join(fn(split_groups(match.group(2))))
                    if new != match.group(2):
                        changed += 1
                    return f"{match.group(1)}{new}"

                lines[i] = re.sub(r"(\bcurves\s+)(\S+)", sub, line)
    return "".join(lines), found, changed


def insert_directive(gateway: Gateway, text: str, nginx_line: str, haproxy_line: str) -> str | None:
    """Insert one directive at the top level of the TLS configuration, if there is a place."""
    if gateway.name == "nginx":
        m = re.search(r"^[ \t]*http\s*\{[^\n]*\n", text, re.M)
        if not m:
            return None
        return text[: m.end()] + f"    {nginx_line}\n" + text[m.end() :]
    m = re.search(r"^global[^\n]*\n", text, re.M)
    if not m:
        return f"global\n    {haproxy_line}\n" + text
    return text[: m.end()] + f"    {haproxy_line}\n" + text[m.end() :]


def _live_lines(text: str) -> list[str]:
    return [ln for ln in text.splitlines() if not ln.lstrip().startswith("#")]


def conf_command_override(gateway: Gateway, text: str, names: tuple[str, ...]) -> str | None:
    """nginx `ssl_conf_command <Name> ...` sets OpenSSL options after the dedicated directives, so it
    can override them. Returns a reason if the config uses it for one of `names`."""
    if gateway.name != "nginx":
        return None
    pattern = re.compile(r"\bssl_conf_command\s+(?:" + "|".join(names) + r")\b[^;]*", re.I)
    hits = [m.group(0).strip() for ln in _live_lines(text) for m in pattern.finditer(ln)]
    if hits:
        return f"`{hits[0]}` is set separately and overrides the directive this mutation edits"
    return None


def group_directive(gateway: Gateway, groups: str) -> tuple[str, str]:
    return f"ssl_ecdh_curve {groups};", f"ssl-default-bind-curves {groups}"


class Mutation(ABC):
    id: str
    description: str
    breaks_config: bool = False  # expected to stop the gateway from starting

    @abstractmethod
    def apply(self, gateway: Gateway, text: str) -> MutationOutcome: ...

    def shadow_reason(self, gateway: Gateway, original: str, mutated: str) -> str | None:
        """Why the change might not take effect even though it was applied; None if nothing is known.

        A static check on the config text. It is only consulted when the harness saw no effect: a
        mutation that was detected evidently took effect, and one that was not detected despite a
        known override is reported as SHADOWED (not applicable), not as a miss.
        """
        return None

    def detect(self, baseline: list[ProbeOutcome], mutated: list[ProbeOutcome]) -> Detection:
        """Default: any behavioural difference in any client profile counts as detected."""
        by_name = {p.profile: p for p in mutated}
        for before in baseline:
            after = by_name.get(before.profile)
            if after is not None and after.signature() != before.signature():
                return Detection(True, f"{before.profile}: {_describe(before)} -> {_describe(after)}")
        return Detection(False, "no client profile behaved differently")


def _describe(p: ProbeOutcome) -> str:
    if not p.handshake_ok:
        return f"handshake failed{f' (alert {p.alert})' if p.alert else ''}"
    return f"{p.tls_version} {p.negotiated_group}"


def finish(gateway: Gateway, name: str, before: str, after: str | None, note: str) -> MutationOutcome:
    if after is None or after == before:
        return MutationOutcome(False, None, note)
    return MutationOutcome(True, after, note, unified_diff(before, after, name))
