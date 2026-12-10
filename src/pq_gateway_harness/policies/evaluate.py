"""Evaluate policies against observed baseline handshakes. Nothing here reads a config or infers.

A policy states which key-exchange group a given client profile must have negotiated. The verdict
wording is deliberately narrow: the observed handshake does or does not match the key-exchange
parameters of the policy. It is not a statement of compliance or certification.
"""

from __future__ import annotations

import re
from typing import Any

from pq_gateway_harness.policies.spec import OBSOLETE_GROUPS, Policy

MATCHES = "MATCHES"
DOES_NOT_MATCH = "DOES_NOT_MATCH"
NOT_EVALUATED = "NOT_EVALUATED"
STATES = (MATCHES, DOES_NOT_MATCH, NOT_EVALUATED)

NOT_EVALUATED_REASONS = ("BASELINE_NOT_STARTED", "PROFILE_NOT_RUN", "OFFER_NOT_VERIFIED")

STATEMENT = "observed handshake matches the key-exchange parameters of {policy}"
NEGATIVE_STATEMENT = "observed handshake does not match the key-exchange parameters of {policy}"
DISCLAIMER = (
    "These results describe one observed handshake each. They are not an assessment against any standard."
)

_MLKEM = re.compile(r"mlkem(\d+)", re.I)


def mlkem_parameter_set(group: str | None) -> int | None:
    """512, 768 or 1024 for a group whose name contains an ML-KEM parameter set, else None."""
    m = _MLKEM.search(group or "")
    return int(m.group(1)) if m else None


_CLASSICAL_PART = {"x25519": "X25519", "secp256r1": "P-256", "secp384r1": "P-384"}
_KEX = re.compile(r"^(x25519|secp256r1|secp384r1)?mlkem(\d+)$", re.I)


def describe_key_exchange(group: str | None) -> str | None:
    """ "pure ML-KEM-1024", "hybrid P-384 + ML-KEM-1024", ... or None for a classical or unknown group."""
    m = _KEX.match((group or "").strip())
    if not m:
        return None
    if m.group(1):
        return f"hybrid {_CLASSICAL_PART[m.group(1).lower()]} + ML-KEM-{m.group(2)}"
    return f"pure ML-KEM-{m.group(2)}"


def is_obsolete_group(group: str | None) -> bool:
    return bool(group) and str(group).strip().lower() in OBSOLETE_GROUPS


def _kind(observation: dict[str, Any]) -> str:
    return f" ({observation['key_exchange']})" if observation.get("key_exchange") else ""


def _observation(policy: Policy, profile: dict[str, Any]) -> dict[str, Any]:
    group = profile.get("negotiated_group") if profile.get("handshake_ok") else None
    base = {
        "profile": profile["profile"],
        "negotiated_group": group,
        "key_exchange": describe_key_exchange(group),
        "tls_version": profile.get("tls_version"),
        "offer_verified": profile.get("offer_verified"),
    }
    if profile.get("offer_verified") is not True:
        return {
            **base,
            "result": NOT_EVALUATED,
            "reason": "the ClientHello was not verified against the offer",
        }
    if not profile.get("handshake_ok"):
        alert = profile.get("alert")
        how = f"alert {alert}" if alert else "no handshake completed"
        return {**base, "result": DOES_NOT_MATCH, "reason": f"the handshake failed ({how})"}
    accepted = {g.lower() for g in policy.accept_groups}
    if (group or "").lower() in accepted:
        kind = f" ({base['key_exchange']})" if base["key_exchange"] else ""
        return {**base, "result": MATCHES, "reason": f"negotiated {group}{kind}"}
    level = mlkem_parameter_set(group)
    wanted = {mlkem_parameter_set(g) for g in policy.accept_groups} - {None}
    if level is not None and wanted and level not in wanted:
        need = "/".join(str(w) for w in sorted(wanted))  # type: ignore[type-var]
        note = f"; this policy needs ML-KEM-{need}, got ML-KEM-{level}"
    elif level is None:
        note = "; no ML-KEM group was negotiated"
    elif level in wanted:
        note = f"; ML-KEM-{level} was used, but not in a form this policy accepts"
    else:
        note = ""
    return {
        **base,
        "result": DOES_NOT_MATCH,
        "reason": f"negotiated {group}{_kind(base)}, not one of {', '.join(policy.accept_groups)}{note}",
    }


def evaluate_policy(policy: Policy, result: dict[str, Any]) -> dict[str, Any]:
    """One policy against one result record (a config on an image), baseline only."""
    started = result["baseline"]["start"]["started"]
    by_profile = {p["profile"]: p for p in result["baseline"]["profiles"]}
    observations: list[dict[str, Any]] = []
    missing: list[str] = []
    for name in policy.profiles:
        if name in by_profile:
            observations.append(_observation(policy, by_profile[name]))
        else:
            missing.append(name)
    state, reason_code, reason = _combine(started, observations, missing)
    return {
        "policy": policy.id,
        "policy_version": policy.version,
        "state": state,
        "not_evaluated_reason": reason_code,
        "reason": reason,
        "observations": observations,
    }


def _combine(
    started: bool, observations: list[dict[str, Any]], missing: list[str]
) -> tuple[str, str | None, str]:
    if not started:
        return (
            NOT_EVALUATED,
            "BASELINE_NOT_STARTED",
            "the baseline config did not start; nothing was observed",
        )
    matched = [o for o in observations if o["result"] == MATCHES]
    if matched:
        o = matched[0]
        return MATCHES, None, f"{o['profile']} negotiated {o['negotiated_group']}{_kind(o)}"
    failed = [o for o in observations if o["result"] == DOES_NOT_MATCH]
    if failed:
        o = failed[0]
        return DOES_NOT_MATCH, None, f"{o['profile']}: {o['reason']}"
    if not observations:
        return (
            NOT_EVALUATED,
            "PROFILE_NOT_RUN",
            f"the run did not include client profile {', '.join(missing)}",
        )
    return NOT_EVALUATED, "OFFER_NOT_VERIFIED", observations[0]["reason"]


def observed_obsolete(result: dict[str, Any]) -> list[dict[str, Any]]:
    """Baseline handshakes where an obsolete draft group was negotiated or selected by the server."""
    found = []
    for p in result["baseline"]["profiles"]:
        for field in ("negotiated_group", "server_hello_group"):
            group = p.get(field)
            if is_obsolete_group(group):
                found.append({"profile": p["profile"], "field": field, "group": group})
    return found


def evaluate_result(
    policies: list[Policy], result: dict[str, Any], configured: list[dict[str, Any]] | None = None
) -> dict[str, Any]:
    """The `policy` block stored on a result record."""
    return {
        "evaluations": [evaluate_policy(p, result) for p in policies],
        "obsolete_groups": {"configured": configured or [], "observed": observed_obsolete(result)},
    }
