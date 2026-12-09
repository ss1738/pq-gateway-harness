"""Policy gates: `--fail-on policy:<id>:<state>` and the policy part of baseline comparison."""

from __future__ import annotations

from typing import Any

from pq_gateway_harness.policies.evaluate import STATES

PREFIX = "policy:"
_STATE_WORDS = {s.lower().replace("_", "-"): s for s in STATES}  # does-not-match -> DOES_NOT_MATCH


class GateError(ValueError):
    """A --fail-on policy gate is malformed or refers to a policy that was not evaluated."""


def split_fail_on(values: list[str] | None) -> tuple[set[str], list[tuple[str, str]]]:
    """Separate plain verdicts from policy gates. Raises GateError for a malformed gate."""
    verdicts: set[str] = set()
    gates: list[tuple[str, str]] = []
    for value in values or []:
        if not value.startswith(PREFIX):
            verdicts.add(value)
            continue
        parts = value.split(":")
        if len(parts) != 3 or not parts[1]:
            raise GateError(
                f"--fail-on {value!r}: expected policy:<policy-id>:<state>, "
                f"with <state> one of {', '.join(sorted(_STATE_WORDS))}"
            )
        state = _STATE_WORDS.get(parts[2].lower())
        if state is None:
            raise GateError(
                f"--fail-on {value!r}: unknown policy state {parts[2]!r}; "
                f"use one of {', '.join(sorted(_STATE_WORDS))}"
            )
        gates.append((parts[1], state))
    return verdicts, gates


def check_gates_can_fire(gates: list[tuple[str, str]], known: set[str], selected: set[str]) -> None:
    """A gate on a policy the run will not evaluate would pass silently, so it is an error."""
    for pid, _ in gates:
        if pid not in known:
            raise GateError(
                f"--fail-on policy:{pid}:...: no policy named {pid!r}; known: {', '.join(sorted(known))}"
            )
        if pid not in selected:
            raise GateError(
                f"--fail-on policy:{pid}:...: policy {pid!r} is not evaluated in this run; add --policy {pid}"
            )


def policy_hits(manifest: dict[str, Any], gates: list[tuple[str, str]]) -> list[str]:
    hits = []
    for r in manifest["results"]:
        for e in (r.get("policy") or {}).get("evaluations", []):
            if (e["policy"], e["state"]) in gates:
                hits.append(f"{r['config_id']} on {r['image_ref']}: {e['policy']} {e['state']}")
    return hits


def policy_changes(a: dict[str, Any], b: dict[str, Any]) -> list[dict[str, Any]]:
    """Per-policy state changes between two results of the same config and image."""
    ea = {e["policy"]: e for e in (a.get("policy") or {}).get("evaluations", [])}
    eb = {e["policy"]: e for e in (b.get("policy") or {}).get("evaluations", [])}
    out = []
    for pid in sorted(set(ea) | set(eb)):
        was, now = ea.get(pid), eb.get(pid)
        before = was["state"] if was else None
        after = now["state"] if now else None
        if before == after and (was or {}).get("policy_version") == (now or {}).get("policy_version"):
            continue
        out.append(
            {
                "policy": pid,
                "from": before,
                "to": after,
                "reason": (now or {}).get("reason", ""),
                "versions": ((was or {}).get("policy_version"), (now or {}).get("policy_version")),
                "regression": before == "MATCHES" and after == "DOES_NOT_MATCH",
            }
        )
    return out
