"""Read the negotiated group from an origin gateway's own log line.

This is the origin's report of the handshake it completed with the edge. It is not inferred
from the origin config, and it is not the client-to-edge handshake.
"""

from __future__ import annotations

import re

from pq_gateway_harness.tls.parse import canonical_group, is_hybrid_group

# nginx:  "origin-leg protocol=TLSv1.3 group=X25519 cipher=..."
# HAProxy log-format using ssl_fc_curve: "origin-leg protocol=TLSv1.3 group=X25519MLKEM768"
_GROUP_EQ = re.compile(r"(?:^|[\s,])(?:group|ssl_curve|ssl_fc_curve)=([A-Za-z0-9_.:-]+)", re.I)
# nginx default-style: "TLSv1.3 X25519MLKEM768"
_PROTO_GROUP = re.compile(
    r"\b(TLSv1\.[0-3]|TLSV1\.[0-3])\s+([A-Za-z0-9_.:-]+)",
    re.I,
)
_PROTO_EQ = re.compile(r"(?:^|[\s,])(?:protocol|ssl_protocol|ssl_fc_protocol)=([A-Za-z0-9_.:-]+)", re.I)
# openssl s_client can glue the status line onto the previous field: "300 (sHTTP/1.1 200 OK"
_HTTP_STATUS = re.compile(r"HTTP/\d(?:\.\d)?\s+(\d{3})\b")


def parse_origin_log(text: str) -> dict[str, str | None]:
    """Return the last observed origin-leg protocol and group in `text`.

    Later lines win, because a proxied request is logged after the gateway starts. A line
    with no group yields group=None; callers must then record ORIGIN_LEG_NOT_OBSERVED.
    """
    protocol: str | None = None
    group: str | None = None
    for raw in text.splitlines():
        line = raw.strip()
        if not line:
            continue
        found_group = _GROUP_EQ.search(line)
        found_proto = _PROTO_EQ.search(line)
        if found_group:
            group = canonical_group(found_group.group(1))
            if found_proto:
                protocol = found_proto.group(1)
            continue
        pair = _PROTO_GROUP.search(line)
        if pair and "group=" not in line.lower():
            protocol = pair.group(1)
            group = canonical_group(pair.group(2))
    return {"protocol": protocol, "group": group}


def origin_hybrid(group: str | None) -> bool:
    return is_hybrid_group(group)


def origin_log_delta(before: str, after: str) -> str:
    """Return only the origin log text written after `before`.

    Readiness probes and earlier client handshakes can already have written group lines.
    Those lines are not the edge-to-origin hop. If `after` is not a continuation of
    `before`, the new text cannot be isolated and the caller must treat the group as
    unobserved rather than parse the whole log.
    """
    if after.startswith(before):
        return after[len(before) :]
    before_lines = before.splitlines()
    after_lines = after.splitlines()
    if after_lines[: len(before_lines)] == before_lines:
        delta = "\n".join(after_lines[len(before_lines) :])
        if after.endswith("\n") and delta:
            delta += "\n"
        return delta
    return ""


def http_status(text: str) -> int | None:
    """Last HTTP status code in an s_client transcript, or None."""
    found = list(_HTTP_STATUS.finditer(text))
    if not found:
        return None
    return int(found[-1].group(1))


def http_reached_client(text: str) -> bool:
    """True only when the transcript contains a 2xx HTTP status line."""
    code = http_status(text)
    return code is not None and 200 <= code < 300
