"""Verdict logic. Pure functions over probe outcomes, so they can be tested without Docker."""

from __future__ import annotations

from typing import Any

from pq_gateway_harness.clients.profiles import PROFILES
from pq_gateway_harness.docker.session import ConfigRun
from pq_gateway_harness.mutations.base import Mutation
from pq_gateway_harness.tls.parse import ProbeOutcome

VERDICTS = [
    "CONFIG_START_FAILED",
    "CONFIG_VALIDATION_ERROR",
    "TEST_ENVIRONMENT_ERROR",
    "PQ_HYBRID_NEGOTIATED",
    "PQ_HYBRID_NOT_NEGOTIATED",
    "NO_PQ_CAPABILITY_IN_IMAGE",
    "CLASSICAL_FALLBACK_PRESERVED",
    "CLASSICAL_FALLBACK_NOT_PRESERVED",
    "MUTATION_DETECTED",
    "MUTATION_NOT_DETECTED",
    "MUTATION_INVALID",
    "BASELINE_NOT_STARTABLE",
]


def start_verdict(run: ConfigRun) -> str | None:
    if run.start.started:
        return None
    if run.start.phase == "environment":
        return "TEST_ENVIRONMENT_ERROR"
    if run.start.phase in ("precheck", "check"):
        return "CONFIG_VALIDATION_ERROR"
    return "CONFIG_START_FAILED"


def fallback_verdict(outcomes: list[ProbeOutcome]) -> str | None:
    """Classical fallback is judged on the classical-only client when it ran, else on any
    client that offers no PQ group."""
    classical = [p for p in outcomes if not PROFILES[p.profile].offers_pq]
    if not classical:
        return None
    named = [p for p in classical if p.profile == "classical-only"]
    ok = named[0].handshake_ok if named else any(p.handshake_ok for p in classical)
    return "CLASSICAL_FALLBACK_PRESERVED" if ok else "CLASSICAL_FALLBACK_NOT_PRESERVED"


def baseline_verdicts(run: ConfigRun, capability: dict[str, Any] | None) -> tuple[list[str], dict[str, Any]]:
    failed = start_verdict(run)
    if failed:
        verdicts = [failed]
        details: dict[str, Any] = {"failure": run.start.failure.to_dict() if run.start.failure else None}
        category = run.start.failure.category if run.start.failure else None
        if category == "tls_library_limitation" and capability and capability.get("capable") is False:
            # The config asks for something this image's TLS library cannot do. That is a property
            # of the image, not necessarily a mistake in the config.
            verdicts.append("NO_PQ_CAPABILITY_IN_IMAGE")
            details["capability_evidence"] = capability.get("evidence")
        return verdicts, details
    outcomes = run.profiles
    verdicts = []
    details = {}
    pq_clients = [p for p in outcomes if PROFILES[p.profile].offers_pq]
    if any(p.hybrid_used for p in outcomes):
        verdicts.append("PQ_HYBRID_NEGOTIATED")
        details["hybrid_profiles"] = [p.profile for p in outcomes if p.hybrid_used]
    elif capability is not None and capability.get("capable") is False:
        verdicts.append("NO_PQ_CAPABILITY_IN_IMAGE")
        details["capability_evidence"] = capability.get("evidence")
    elif pq_clients:
        verdicts.append("PQ_HYBRID_NOT_NEGOTIATED")
        details["pq_client_results"] = {
            p.profile: (
                f"handshake failed (alert {p.alert})"
                if not p.handshake_ok
                else f"{p.tls_version} {p.negotiated_group}"
            )
            for p in pq_clients
        }
    fallback = fallback_verdict(outcomes)
    if fallback:
        verdicts.append(fallback)
    return verdicts, details


def mutation_verdict(
    mutation: Mutation, baseline: ConfigRun, mutated: ConfigRun | None, applied: bool, note: str
) -> dict[str, Any]:
    """Compare a mutated run against the baseline and decide what the mutation showed."""
    base = {"mutation": mutation.id, "description": mutation.description, "applied": applied}
    if not baseline.start.started:
        return {
            **base,
            "verdict": "BASELINE_NOT_STARTABLE",
            "reason": "the baseline config did not start",
        }
    if not applied or mutated is None:
        return {**base, "verdict": "MUTATION_INVALID", "reason": note}
    if mutation.id == "hybrid-removal" and not any(p.hybrid_used for p in baseline.profiles):
        return {
            **base,
            "verdict": "MUTATION_INVALID",
            "reason": "the baseline negotiated no hybrid group, so there was nothing to remove",
        }
    if not mutated.start.started:
        if mutation.breaks_config:
            failure = mutated.start.failure
            return {
                **base,
                "verdict": "MUTATION_DETECTED",
                "detected_via": "config_start_failed",
                "reason": f"config rejected: {failure.category if failure else 'unknown'}",
            }
        return {
            **base,
            "verdict": "MUTATION_INVALID",
            "reason": "the mutated config did not start: "
            f"{mutated.start.failure.category if mutated.start.failure else 'unknown'}",
        }
    if mutation.breaks_config:
        return {
            **base,
            "verdict": "MUTATION_NOT_DETECTED",
            "detected_via": None,
            "reason": "the gateway accepted a config that should have been rejected",
        }
    detection = mutation.detect(baseline.profiles, mutated.profiles)
    return {
        **base,
        "verdict": "MUTATION_DETECTED" if detection.detected else "MUTATION_NOT_DETECTED",
        "detected_via": "client_behaviour" if detection.detected else None,
        "reason": detection.reason,
    }
