"""Flag a config that lists an obsolete draft hybrid group (0x6399 X25519Kyber768Draft00).

This reads the config text, so it is a statement about what the file says, not about what a client
negotiated. `position` is `first` when the obsolete group leads a list (the server prefers it) and
`later` when it only appears further down.
"""

from __future__ import annotations

import re
from typing import Any

from pq_gateway_harness.gateways.base import Gateway, split_groups
from pq_gateway_harness.mutations.base import transform_group_lists
from pq_gateway_harness.policies.spec import OBSOLETE_GROUPS

_CONF_COMMAND = re.compile(r"\bssl_conf_command\s+(?:Groups|Curves)\s+([^;{}\s]+)", re.I)


def find_obsolete_in_config(gateway: Gateway, text: str) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    for number, line in enumerate(text.splitlines(), start=1):
        if line.lstrip().startswith("#"):
            continue
        lists: list[tuple[str, list[str]]] = []

        def collect(groups: list[str], _lists: list[tuple[str, list[str]]] = lists) -> list[str]:
            _lists.append(("group list", list(groups)))
            return groups

        transform_group_lists(gateway, line, collect)
        if gateway.name == "nginx":
            lists += [("ssl_conf_command", split_groups(m.group(1))) for m in _CONF_COMMAND.finditer(line)]
        for directive, groups in lists:
            for index, group in enumerate(groups):
                if group.lower() in OBSOLETE_GROUPS:
                    findings.append(
                        {
                            "group": group,
                            "codepoint": OBSOLETE_GROUPS[group.lower()],
                            "position": "first" if index == 0 else "later",
                            "line": number,
                            "directive": directive,
                            "text": line.strip()[:160],
                        }
                    )
    return findings
