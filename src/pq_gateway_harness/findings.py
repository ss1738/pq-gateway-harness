"""Config findings that combine what a config says, what the image reports and what a handshake showed.

CVE-2026-2673 (OpenSSL 3.5.0 to 3.5.5 and 3.6.0 to 3.6.1; fixed in 3.5.6 and 3.6.2): a TLS 1.3 server whose
group list uses the `DEFAULT` keyword may not send a HelloRetryRequest when the client supports a hybrid group
but predicted only classical key shares, so a classical group is negotiated. The advisory, and the experiments
that checked it against the pinned images, are in docs/experiments/.

A version number alone does not show exposure, because distribution builds backport fixes: the pinned nginx
image links Debian's 3.5.5-1~deb13u2, which is below 3.5.6 upstream and was measured not to show the symptom.
So the finding has three states and says which one it is:

- POSSIBLE      LOW     the config has DEFAULT and the reported version is in the affected range; nobody
                         has watched this server with a client that defers its hybrid key share.
- OBSERVED      MEDIUM  a verified handshake from such a client ended on a classical group with no retry.
- NOT_EXHIBITED MEDIUM  a verified handshake from such a client got a retry and a hybrid group, so this
                         build did not show the symptom whatever its version number says.
"""

from __future__ import annotations

import re
from typing import Any

from pq_gateway_harness.gateways.base import Gateway
from pq_gateway_harness.mutations.base import transform_group_lists
from pq_gateway_harness.tls.parse import is_hybrid_group

FINDING_ID = "DEFAULT_KEYWORD_IN_GROUP_LIST"
CVE = "CVE-2026-2673"
# (first affected, first fixed) per release line, from the OpenSSL advisory of 13 March 2026.
AFFECTED = (((3, 5, 0), (3, 5, 6)), ((3, 6, 0), (3, 6, 2)))
_CONF_COMMAND = re.compile(r"\bssl_conf_command\s+(?:Groups|Curves)\s+([^;{}\s]+)", re.I)
_SPLIT = re.compile(r"[:/]")


def parse_version(text: str | None) -> tuple[int, int, int] | None:
    match = re.match(r"^\s*(\d+)\.(\d+)\.(\d+)", text or "")
    return (int(match.group(1)), int(match.group(2)), int(match.group(3))) if match else None


def in_affected_range(version: tuple[int, int, int] | None) -> bool:
    return version is not None and any(low <= version < fixed for low, fixed in AFFECTED)


def uses_default_keyword(value: str) -> bool:
    """True when `DEFAULT` is an entry of a group list. Only the upper-case keyword was tested."""
    return any(token.lstrip("?*+") == "DEFAULT" for token in _SPLIT.split(value) if token)


def find_default_keyword(gateway: Gateway, text: str) -> list[dict[str, Any]]:
    """Every group list in the config that uses the DEFAULT keyword, with its line number."""
    found: list[dict[str, Any]] = []
    for number, line in enumerate(text.splitlines(), start=1):
        if line.lstrip().startswith("#"):
            continue
        lists: list[tuple[str, str]] = []

        def collect(groups: list[str], _lists: list[tuple[str, str]] = lists) -> list[str]:
            _lists.append(("group list", ":".join(groups)))
            return groups

        transform_group_lists(gateway, line, collect)
        if gateway.name == "nginx":
            lists += [("ssl_conf_command", m.group(1)) for m in _CONF_COMMAND.finditer(line)]
        found += [
            {"directive": directive, "line": number, "list": value, "text": line.strip()[:160]}
            for directive, value in lists
            if uses_default_keyword(value)
        ]
    return found


def deferred_key_share_handshakes(profiles: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Baseline handshakes whose verified offer supports a hybrid group but sent no hybrid key share."""
    out = []
    for p in profiles:
        offered = p.get("client_offered_groups") or []
        shares = p.get("client_key_shares") or []
        if (
            p.get("offer_verified")
            and p.get("handshake_ok")
            and p.get("tls_version") == "TLSv1.3"
            and any(is_hybrid_group(g) for g in offered)
            and not any(is_hybrid_group(g) for g in shares)
        ):
            out.append(p)
    return out


def default_keyword_finding(
    gateway: Gateway, text: str, tls_library: dict[str, Any], profiles: list[dict[str, Any]]
) -> dict[str, Any] | None:
    configured = find_default_keyword(gateway, text)
    library = (tls_library or {}).get("name")
    version = parse_version((tls_library or {}).get("version"))
    if not configured or library != "OpenSSL" or not in_affected_range(version):
        return None
    deferred = deferred_key_share_handshakes(profiles)
    shown = [p for p in deferred if not p.get("hello_retry_request") and not p.get("hybrid_used")]
    recovered = [p for p in deferred if p.get("hello_retry_request") and p.get("hybrid_used")]
    version_text = (tls_library or {}).get("version")
    head = f"The config uses DEFAULT in a group list and the image reports OpenSSL {version_text}"
    in_range = f"which is in the range {CVE} affects upstream"
    deferring = "which supports a hybrid group but sent only classical key shares"
    if shown:
        state, confidence, via = "OBSERVED", "MEDIUM", shown[0]["profile"]
        reason = (
            f"{head}. Profile {via}, {deferring}, ended on {shown[0].get('negotiated_group')} "
            f"with no HelloRetryRequest. That is the behaviour {CVE} describes."
        )
    elif recovered:
        state, confidence, via = "NOT_EXHIBITED", "MEDIUM", recovered[0]["profile"]
        reason = (
            f"{head}, {in_range}. Profile {via}, {deferring}, got a HelloRetryRequest and ended on "
            f"{recovered[0].get('negotiated_group')}. This build did not show the behaviour; it may "
            "carry a distribution backport."
        )
    else:
        state, confidence, via = "POSSIBLE", "LOW", None
        reason = (
            f"{head}, {in_range} (fixed in 3.5.6 and 3.6.2). A version number alone does not show "
            "exposure, because distribution builds backport fixes. No handshake from a client that "
            "defers its hybrid key share was observed, so this is not confirmed. Run the "
            "hybrid-deferred profile to see."
        )
    return {
        "id": FINDING_ID,
        "cve": CVE,
        "state": state,
        "confidence": confidence,
        "reason": reason,
        "library": {
            "name": library,
            "version": version_text,
            "evidence": (tls_library or {}).get("evidence"),
        },
        "configured": configured,
        "observed_with_profile": via,
    }


TICKET_FINDING_ID = "TICKET_KEYS_NOT_PERSISTENT"
_NGINX_TLS = re.compile(r"^\s*(ssl_certificate\s|listen\s[^;]*\bssl\b)", re.M)
_HAPROXY_SSL_BIND = re.compile(r"^\s*bind\s.*\bssl\b.*$", re.M)


def _uncommented(text: str) -> list[tuple[int, str]]:
    return [(n, ln) for n, ln in enumerate(text.splitlines(), start=1) if not ln.lstrip().startswith("#")]


def ticket_keys_finding(gateway: Gateway, text: str, tls_library: dict[str, Any]) -> dict[str, Any] | None:
    """The config terminates TLS and names no ticket key (see docs/experiments/08-*.md)."""
    lines = _uncommented(text)
    body = "\n".join(ln for _, ln in lines)
    if gateway.name == "nginx":
        if re.search(r"^\s*ssl_session_ticket_key\s", body, re.M) or re.search(
            r"^\s*ssl_session_tickets\s+off\b", body, re.M
        ):
            return None
        terminating = [(n, ln) for n, ln in lines if _NGINX_TLS.match(ln)]
        measured = "nginx 1.29.8"
    elif gateway.name == "haproxy":
        if re.search(r"\bno-tls-tickets\b", body):
            return None
        terminating = [
            (n, ln) for n, ln in lines if _HAPROXY_SSL_BIND.match(ln) and "tls-ticket-keys" not in ln
        ]
        measured = "HAProxy 3.2.28"
    else:
        return None
    if not terminating:
        return None
    return {
        "id": TICKET_FINDING_ID,
        "cve": None,
        "state": "POSSIBLE",
        "confidence": "LOW",
        "reason": (
            "The config terminates TLS and names no session ticket key, so the gateway makes its own. "
            "This is a resumption-performance note, not a post-quantum regression: the negotiated group "
            f"is unaffected (experiment 8). Measured on {measured} with a saved hybrid session: after a "
            "restart the gateway rejected the session (3 of 3) and the client did a full handshake with "
            "the same X25519MLKEM768 group; with an explicit key the session was accepted (3 of 3). "
            "This run did not restart the gateway, other versions were not measured, and several "
            "gateways behind one address would each need the same key for tickets to work across them."
        ),
        "library": {
            "name": (tls_library or {}).get("name"),
            "version": (tls_library or {}).get("version"),
            "evidence": (tls_library or {}).get("evidence"),
        },
        "configured": [
            {"directive": "TLS without a ticket key", "line": n, "list": "", "text": ln.strip()[:160]}
            for n, ln in terminating[:3]
        ],
        "observed_with_profile": None,
    }
