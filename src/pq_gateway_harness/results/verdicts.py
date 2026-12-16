"""Verdict logic. Pure functions over probe outcomes, so they can be tested without Docker."""

from __future__ import annotations

from typing import Any

from pq_gateway_harness.docker.session import ConfigRun
from pq_gateway_harness.mutations.base import Mutation
from pq_gateway_harness.tls.origin_log import origin_hybrid
from pq_gateway_harness.tls.parse import ProbeOutcome

VERDICTS = [
    "CONFIG_START_FAILED",
    "CONFIG_VALIDATION_ERROR",
    "TEST_ENVIRONMENT_ERROR",
    "PQ_HYBRID_NEGOTIATED",
    "PQ_HYBRID_NOT_NEGOTIATED",
    "IMAGE_CAPABILITY_MISSING",
    "CLASSICAL_FALLBACK_PRESERVED",
    "CLASSICAL_FALLBACK_NOT_PRESERVED",
    "CLASSICAL_FALLBACK_NOT_TESTED",
    "MUTATION_DETECTED",
    "MUTATION_NOT_DETECTED",
    "MUTATION_INVALID",
    "BASELINE_NOT_STARTABLE",
    "ORIGIN_START_FAILED",
    "ORIGIN_LEG_HYBRID",
    "ORIGIN_LEG_NOT_HYBRID",
    "ORIGIN_LEG_NOT_OBSERVED",
    "CLIENT_HYBRID_ORIGIN_NOT_HYBRID",
]


def start_verdict(run: ConfigRun) -> str | None:
    if run.start.started:
        return None
    if run.start.phase == "environment":
        return "TEST_ENVIRONMENT_ERROR"
    if run.start.phase in ("precheck", "check"):
        return "CONFIG_VALIDATION_ERROR"
    return "CONFIG_START_FAILED"


def fallback_verdict(outcomes: list[ProbeOutcome]) -> tuple[str, str]:
    """Judge classical fallback on the `classical-only` client, and only on it.

    Returns (verdict, reason). NOT_TESTED is for two defined cases: the client matrix has no
    classical-only profile, or that client never reached the gateway so no TLS exchange happened.
    A handshake the gateway refused or reset is an observation, so it is NOT_PRESERVED.
    """
    classical = [p for p in outcomes if p.profile == "classical-only"]
    if not classical:
        return (
            "CLASSICAL_FALLBACK_NOT_TESTED",
            "the client matrix has no classical-only profile",
        )
    probe = classical[0]
    if probe.handshake_ok:
        return (
            "CLASSICAL_FALLBACK_PRESERVED",
            f"classical-only completed {probe.tls_version} {probe.negotiated_group}",
        )
    if not probe.connected and probe.alert is None:
        return (
            "CLASSICAL_FALLBACK_NOT_TESTED",
            "the classical-only client never reached the gateway, so no TLS exchange was observed",
        )
    detail = f"alert {probe.alert}" if probe.alert is not None else "connection closed without completing"
    return "CLASSICAL_FALLBACK_NOT_PRESERVED", f"classical-only handshake failed ({detail})"


def baseline_verdicts(
    run: ConfigRun, capability: dict[str, Any] | None, diagnosis: dict[str, Any] | None = None
) -> tuple[list[str], dict[str, Any]]:
    failed = start_verdict(run)
    if failed:
        verdicts = [failed]
        details: dict[str, Any] = {"failure": run.start.failure.to_dict() if run.start.failure else None}
        capable = capability.get("capable") if capability else None
        if diagnosis is not None:
            details["diagnosis"] = {
                "category": diagnosis["category"],
                "owner": diagnosis["owner"],
                "confidence": diagnosis["confidence"],
            }
            if diagnosis["confidence"] == "LOW":
                # A low-confidence diagnosis may inform the reader but never adds a verdict.
                details["uncertainty"] = (
                    "the cause is not established (LOW confidence); no capability verdict was added"
                )
            elif diagnosis["category"] == "TLS_LIBRARY_CAPABILITY_LIMITATION" and capable is False:
                # The config asks for something this image's TLS library cannot do: a property of the
                # image, not a mistake in the config.
                verdicts.append("IMAGE_CAPABILITY_MISSING")
                details["capability_evidence"] = capability.get("evidence") if capability else None
        else:
            category = run.start.failure.category if run.start.failure else None
            if category == "tls_library_limitation" and capable is False:
                verdicts.append("IMAGE_CAPABILITY_MISSING")
                details["capability_evidence"] = capability.get("evidence") if capability else None
        extra, extra_details = origin_leg_verdicts(run.origin_leg)
        verdicts.extend(extra)
        details.update(extra_details)
        return verdicts, details
    outcomes = run.profiles
    verdicts = []
    details = {}
    pq_clients = [p for p in outcomes if p.offers_pq]
    if any(p.hybrid_used for p in outcomes):
        verdicts.append("PQ_HYBRID_NEGOTIATED")
        details["hybrid_profiles"] = [p.profile for p in outcomes if p.hybrid_used]
    elif capability is not None and capability.get("capable") is False:
        verdicts.append("IMAGE_CAPABILITY_MISSING")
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
    fallback, fallback_reason = fallback_verdict(outcomes)
    verdicts.append(fallback)
    details["classical_fallback_reason"] = fallback_reason
    extra, extra_details = origin_leg_verdicts(run.origin_leg)
    verdicts.extend(extra)
    details.update(extra_details)
    return verdicts, details


def origin_leg_verdicts(leg: dict[str, Any] | None) -> tuple[list[str], dict[str, Any]]:
    """Judge the origin hop only when an origin was configured. Never infer from config text."""
    if not leg or not leg.get("enabled"):
        return [], {}
    details: dict[str, Any] = {
        "origin_leg_reason": leg.get("reason"),
        "origin_group": leg.get("origin_group"),
        "client_group": leg.get("client_group"),
        "origin_log": leg.get("origin_log"),
    }
    if not leg.get("origin_started"):
        return ["ORIGIN_START_FAILED"], details
    group = leg.get("origin_group")
    verdicts: list[str] = []
    if not group:
        verdicts.append("ORIGIN_LEG_NOT_OBSERVED")
    elif origin_hybrid(str(group)):
        verdicts.append("ORIGIN_LEG_HYBRID")
    else:
        verdicts.append("ORIGIN_LEG_NOT_HYBRID")
    if leg.get("split"):
        verdicts.append("CLIENT_HYBRID_ORIGIN_NOT_HYBRID")
    return verdicts, details


def mutation_verdict(
    mutation: Mutation,
    baseline: ConfigRun,
    mutated: ConfigRun | None,
    applied: bool,
    note: str,
    shadowed: str | None = None,
) -> dict[str, Any]:
    """Compare a mutated run against the baseline and decide what the mutation showed.

    `shadowed` is a known reason the change may not reach the effective setting. It only matters when
    the harness saw no effect: that is then not a miss but MUTATION_INVALID with `shadowed` set
    (reported as NOT_APPLICABLE / SHADOWED in coverage). A mutation that was detected took effect.
    """
    verdict = _mutation_verdict(mutation, baseline, mutated, applied, note)
    if shadowed:
        if verdict["verdict"] == "MUTATION_NOT_DETECTED":
            verdict.update(
                verdict="MUTATION_INVALID",
                detected_via=None,
                shadowed=shadowed,
                reason=f"the change is shadowed: {shadowed}",
            )
        elif verdict["verdict"] == "MUTATION_DETECTED":
            verdict["shadow_note"] = shadowed  # it took effect anyway
    return verdict


def _mutation_verdict(
    mutation: Mutation, baseline: ConfigRun, mutated: ConfigRun | None, applied: bool, note: str
) -> dict[str, Any]:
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
