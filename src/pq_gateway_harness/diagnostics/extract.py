"""Pull structured facts (error lines, config location, subject) out of gateway output."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

_LEVELS = re.compile(r"\[(emerg|alert|crit|error|ALERT|ERROR|WARNING)\]")
_NGINX_PREFIX = re.compile(r"^(?:\d{4}/\d\d/\d\d \d\d:\d\d:\d\d )?(?:nginx: )?\[\w+\] (?:\d+#\d+: )?")
_HAPROXY_PREFIX = re.compile(r"^\[\w+\]\s+\(\d+\)\s*:\s*")


def error_lines(text: str, limit: int = 6) -> list[dict[str, Any]]:
    """Error-level lines with their line number in the log. nginx prints each error twice (once
    timestamped, once prefixed 'nginx:'); duplicates are collapsed."""
    seen: set[str] = set()
    out: list[dict[str, Any]] = []
    for number, line in enumerate(text.splitlines(), start=1):
        if not _LEVELS.search(line):
            continue
        norm = _HAPROXY_PREFIX.sub("", _NGINX_PREFIX.sub("", line.strip()))
        if norm in seen:
            continue
        seen.add(norm)
        out.append({"log_line": number, "text": line.strip()[:400]})
        if len(out) >= limit:
            break
    if not out:  # no recognised level: keep the tail, which is usually where the process gave up
        tail = [(n, ln) for n, ln in enumerate(text.splitlines(), start=1) if ln.strip()][-3:]
        out = [{"log_line": n, "text": ln.strip()[:400]} for n, ln in tail]
    return out


def log_location(gateway: str, line: str) -> tuple[str, int] | None:
    """(file, line) as printed by the gateway itself in one error line."""
    if gateway == "nginx":
        m = re.search(r" in (\S+?):(\d+)\s*$", line)
    else:
        m = re.search(r"\[([^\]\s:]+):(\d+)\]", line)
    return (m.group(1), int(m.group(2))) if m else None


def config_line(config_text: str, number: int) -> str | None:
    lines = config_text.splitlines()
    return lines[number - 1].strip()[:200] if 1 <= number <= len(lines) else None


def find_unique_line(config_text: str, needle: str) -> int | None:
    """Line number of the only non-comment line containing `needle`; None if zero or several."""
    hits = [
        n
        for n, ln in enumerate(config_text.splitlines(), start=1)
        if needle in ln and not ln.lstrip().startswith("#")
    ]
    return hits[0] if len(hits) == 1 else None


def directive_of(line: str | None) -> str | None:
    if not line:
        return None
    first = line.strip().split(None, 1)[0].rstrip(";{")
    return first or None


_SUBJECT = {
    "nginx": [
        r'cannot load certificate(?: key)? "([^"]+)"',
        r'BIO_new_file\("([^"]+)"\)',
        r'open\(\) "([^"]+)" failed',
        r"\(SSL: [^)]*fopen\(([^,]+),",
    ],
    "haproxy": [
        r"error opening file '([^']+)'",
        r"unable to stat SSL certificate from file '([^']+)'",
        r"unable to (?:load|open)[^']*'([^']+)'",
        r"cannot open[^']*'([^']+)'",
        r"cannot bind UNIX socket[^\n]*\[([^\]]+)\]",
        r"failed to open[^']*'([^']+)'",
    ],
}


def subject_path(gateway: str, text: str) -> str | None:
    for pattern in _SUBJECT[gateway]:
        m = re.search(pattern, text)
        if m:
            return m.group(1).strip()
    return None


def rejected_directive(gateway: str, text: str) -> str | None:
    m = re.search(
        r'unknown directive "([^"]+)"' if gateway == "nginx" else r"unknown keyword '([^']+)'", text
    )
    return m.group(1) if m else None


@dataclass(frozen=True)
class RejectedGroups:
    """What a TLS-library rejection of a group list points at.

    basis `named`: the library said which group(s) ("group 'X' cannot be set").
    basis `unrecognised`: it did not, but these list entries are not known group names.
    basis `list`: it did not, and every entry is a known name, so the message cannot say which entry
    failed; `groups` is then every entry of the list the gateway printed.
    """

    groups: list[str]
    basis: str  # "named" | "unrecognised" | "list"
    whole_list: str | None = None


def rejected_groups(text: str, known: set[str]) -> RejectedGroups | None:
    listed = re.search(r'SSL_CTX_set1_curves_list\("([^"]+)"', text)
    whole = listed.group(1) if listed else None
    named = list(dict.fromkeys(re.findall(r"group '([^']+)' cannot be set", text)))
    if named:
        return RejectedGroups(named, "named", whole)
    if not whole:
        return None
    entries = [g for g in whole.split(":") if g]
    unknown = [g for g in entries if g.lower() not in known]
    if unknown:
        return RejectedGroups(unknown, "unrecognised", whole)
    return RejectedGroups(entries, "list", whole)
