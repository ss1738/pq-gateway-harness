"""Per-handshake evidence: the declared offer, what the ClientHello actually carried, what the
gateway did, and what that supports. Pure functions, no Docker."""

from __future__ import annotations

from typing import Any

from pq_gateway_harness.clients.spec import ClientProfile
from pq_gateway_harness.tls.parse import ProbeOutcome, canonical_group


def verify_offer(profile: ClientProfile, outcome: ProbeOutcome) -> tuple[bool | None, list[str]]:
    """Did the ClientHello carry the offer the profile declares?

    OpenSSL silently drops groups it does not know, so the declaration alone is not evidence.
    Returns (None, ...) when no ClientHello was seen at all.
    """
    if not outcome.client_offered_versions and not outcome.client_offered_groups:
        return None, ["no ClientHello was observed, so the offer could not be verified"]
    problems: list[str] = []
    declared = [canonical_group(g) or g for g in profile.groups]
    if outcome.client_offered_groups != declared:
        problems.append(f"groups sent {outcome.client_offered_groups} differ from declared {declared}")
    if profile.offers_tls13:
        shares = [canonical_group(g) or g for g in profile.key_shares]
        if outcome.client_key_shares != shares:
            problems.append(f"key shares sent {outcome.client_key_shares} differ from declared {shares}")
    if outcome.client_offered_versions != sorted(profile.offered_tls_versions):
        problems.append(
            f"TLS versions sent {outcome.client_offered_versions} differ from declared "
            f"{sorted(profile.offered_tls_versions)}"
        )
    return not problems, problems


def _is_pq(outcome: ProbeOutcome) -> bool:
    return outcome.hybrid_used


def explain(profile: ClientProfile, outcome: ProbeOutcome) -> tuple[str, list[str]]:
    """A concise reason for the outcome and the verdicts this single handshake supports.

    `supports` lists verdicts this handshake is evidence for. The run-level verdict is decided in
    results/verdicts.py from all handshakes; a handshake never claims more than it observed.
    """
    offered = ", ".join(profile.groups) or "default groups"
    versions = "/".join(profile.offered_tls_versions)
    if outcome.handshake_ok:
        got = f"{outcome.tls_version} with {outcome.negotiated_group}"
        if _is_pq(outcome):
            return (
                f"Offered {offered} over {versions}; the gateway selected {outcome.negotiated_group}, a "
                f"hybrid post-quantum group ({got}). Observed in a completed handshake.",
                ["PQ_HYBRID_NEGOTIATED"],
            )
        if profile.offers_pq:
            return (
                f"Offered {offered} over {versions} including a hybrid group, but the gateway completed "
                f"the handshake with {got}. The hybrid group was available and was not selected.",
                ["PQ_HYBRID_NOT_NEGOTIATED"],
            )
        if profile.id == "classical-only":
            return (
                f"Offered only classical groups ({offered}); the gateway completed {got}.",
                ["CLASSICAL_FALLBACK_PRESERVED"],
            )
        if profile.offered_tls_versions == ["TLSv1.2"]:
            return (
                f"Offered {versions} only; the gateway accepted it and completed {got}. Hybrid groups "
                "are not defined for TLS 1.2, so this says nothing about post-quantum support.",
                [],
            )
        return f"Offered {offered} over {versions}; the gateway completed {got}.", []
    reason = f"alert {outcome.alert}" if outcome.alert is not None else (outcome.error or "no handshake")
    if not outcome.connected and outcome.alert is None:
        return (
            "The client never reached the gateway, so no TLS exchange was observed. "
            "This is not evidence about the gateway's TLS policy.",
            ["CLASSICAL_FALLBACK_NOT_TESTED"] if profile.id == "classical-only" else [],
        )
    if profile.offers_pq:
        only = " only" if all(g.startswith("X25519MLKEM") or "MLKEM" in g for g in profile.groups) else ""
        return (
            f"Offered {offered}{only} over {versions}; the handshake failed ({reason}). The gateway did "
            "not select any offered group, so no hybrid group was negotiated.",
            ["PQ_HYBRID_NOT_NEGOTIATED"],
        )
    if profile.id == "classical-only":
        return (
            f"Offered only classical groups ({offered}); the handshake failed ({reason}), so classical "
            "fallback was not available to this client.",
            ["CLASSICAL_FALLBACK_NOT_PRESERVED"],
        )
    if profile.offered_tls_versions == ["TLSv1.2"]:
        return (
            f"Offered {versions} only; the gateway refused it ({reason}). TLS 1.2 clients cannot connect.",
            [],
        )
    return f"Offered {offered} over {versions}; the handshake failed ({reason}).", []


def handshake_record(
    profile: ClientProfile,
    outcome: ProbeOutcome,
    *,
    client_log: str | None,
    gateway_log: str | None,
    exit_code: int | None,
) -> dict[str, Any]:
    verified, problems = verify_offer(profile, outcome)
    explanation, supports = explain(profile, outcome)
    return {
        "client_profile": profile.offer(),
        "offer_verified": verified,
        "offer_problems": problems,
        "observed": {
            "handshake_ok": outcome.handshake_ok,
            "negotiated_tls_version": outcome.tls_version,
            "negotiated_group": outcome.negotiated_group,
            "server_selected_group": outcome.server_hello_group,
            "hybrid_used": outcome.hybrid_used,
            "alert": outcome.alert,
            "error": outcome.error,
            "cipher": outcome.cipher,
            "client_sent": {
                "tls_versions": outcome.client_offered_versions,
                "groups": outcome.client_offered_groups,
                "key_shares": outcome.client_key_shares,
            },
        },
        "explanation": explanation,
        "supports": supports,
        "evidence": {
            "client_transcript": client_log,
            "gateway_log": gateway_log,
            "client_exit_code": exit_code,
        },
    }
