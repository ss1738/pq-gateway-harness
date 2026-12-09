"""policies.json: what the policy evaluations in a manifest add up to, plus the renderers.

Built only from the evaluations recorded in the manifest (which were computed from observed baseline
handshakes). Bundles from before policies have none, and produce an empty report.
"""

from __future__ import annotations

from typing import Any

from pq_gateway_harness.policies.evaluate import (
    DISCLAIMER,
    MATCHES,
    NEGATIVE_STATEMENT,
    STATEMENT,
    STATES,
    describe_key_exchange,
)

LABEL = "observed key-exchange parameters per policy, not an assessment against any standard"
SCHEMA_VERSION = 1


def statement(evaluation: dict[str, Any]) -> str:
    pid = evaluation["policy"]
    if evaluation["state"] == MATCHES:
        return STATEMENT.format(policy=pid)
    if evaluation["state"] == "DOES_NOT_MATCH":
        return NEGATIVE_STATEMENT.format(policy=pid)
    return f"not evaluated against {pid}"


def compute_policy_report(manifest: dict[str, Any]) -> dict[str, Any]:
    cells: list[dict[str, Any]] = []
    flags: list[dict[str, Any]] = []
    for r in manifest["results"]:
        block = r.get("policy")
        if not block:
            continue
        for e in block["evaluations"]:
            cells.append(
                {
                    "config_id": r["config_id"],
                    "image_ref": r["image_ref"],
                    "policy": e["policy"],
                    "policy_version": e["policy_version"],
                    "state": e["state"],
                    "not_evaluated_reason": e["not_evaluated_reason"],
                    "reason": e["reason"],
                    "statement": statement(e),
                    "observations": e["observations"],
                }
            )
        for kind in ("configured", "observed"):
            for f in block["obsolete_groups"][kind]:
                flags.append({"config_id": r["config_id"], "image_ref": r["image_ref"], "kind": kind, **f})
    definitions = {d["id"]: d for d in (manifest.get("policies") or {}).get("definitions", [])}
    ids = sorted({c["policy"] for c in cells} | set(definitions))
    policies = []
    for pid in ids:
        mine = [c for c in cells if c["policy"] == pid]
        counts = {s: sum(1 for c in mine if c["state"] == s) for s in STATES}
        kinds: dict[str, int] = {}
        for c in mine:  # read from the group name, so bundles written before `key_exchange` still report it
            for o in c["observations"]:
                described = describe_key_exchange(o.get("negotiated_group"))
                if described:
                    kinds[described] = kinds.get(described, 0) + 1
        policies.append(
            {
                "id": pid,
                "kinds_seen": dict(sorted(kinds.items())),
                "version": definitions.get(pid, {}).get("version")
                or (mine[0]["policy_version"] if mine else 0),
                "description": definitions.get(pid, {}).get("description", ""),
                "profiles": definitions.get(pid, {}).get("profiles", []),
                "accept_groups": definitions.get(pid, {}).get("accept_groups", []),
                "matches": counts["MATCHES"],
                "does_not_match": counts["DOES_NOT_MATCH"],
                "not_evaluated": counts["NOT_EVALUATED"],
            }
        )
    return {
        "schema_version": SCHEMA_VERSION,
        "label": LABEL,
        "run_id": manifest.get("run", {}).get("id", ""),
        "policies": policies,
        "cells": cells,
        "obsolete_groups": flags,
        "totals": {
            "matches": sum(p["matches"] for p in policies),
            "does_not_match": sum(p["does_not_match"] for p in policies),
            "not_evaluated": sum(p["not_evaluated"] for p in policies),
            "obsolete_group_flags": len(flags),
        },
    }


def _short(state: str) -> str:
    return {"MATCHES": "matches", "DOES_NOT_MATCH": "does not match", "NOT_EVALUATED": "not evaluated"}[state]


def render_terminal_policies(report: dict[str, Any]) -> str:
    out = [f"POLICY RESULTS ({report['label']})"]
    rows = [("POLICY", "MATCHES", "DOES NOT MATCH", "NOT EVALUATED")]
    rows += [
        (p["id"], str(p["matches"]), str(p["does_not_match"]), str(p["not_evaluated"]))
        for p in report["policies"]
    ]
    widths = [max(len(r[i]) for r in rows) for i in range(4)]
    out += ["  ".join(c.ljust(widths[i]) for i, c in enumerate(r)).rstrip() for r in rows]
    for c in report["cells"]:
        if c["state"] != MATCHES:
            out.append(f"  {c['config_id']} on {c['image_ref']}: {c['statement']} ({c['reason']})")
    for f in report["obsolete_groups"]:
        out.append(f"  OBSOLETE GROUP {f['config_id']} on {f['image_ref']}: {_flag_text(f)}")
    for p in report["policies"]:
        if p["kinds_seen"]:
            out.append(f"  {p['id']} saw: " + ", ".join(f"{k} x{n}" for k, n in p["kinds_seen"].items()))
    out.append(DISCLAIMER)
    return "\n".join(out)


def _flag_text(f: dict[str, Any]) -> str:
    if f["kind"] == "configured":
        where = "prefers" if f["position"] == "first" else "lists"
        return f"config {where} {f['group']} ({f['codepoint']}), line {f['line']}: {f['text']}"
    return f"{f['profile']} handshake {f['field'].replace('_', ' ')} was {f['group']}"


def render_markdown_policies(report: dict[str, Any]) -> list[str]:
    lines = ["", "## Policy results", "", f"_{report['label']}_", ""]
    lines += [
        "| Policy | Profile(s) | Accepted group(s) | Matches | Does not match | Not evaluated |",
        "|---|---|---|---|---|---|",
    ]
    for p in report["policies"]:
        lines.append(
            f"| `{p['id']}` | {', '.join(p['profiles'])} | {', '.join(p['accept_groups'])} | "
            f"{p['matches']} | {p['does_not_match']} | {p['not_evaluated']} |"
        )
    seen = [
        f"- `{p['id']}` saw " + ", ".join(f"{k} x{n}" for k, n in p["kinds_seen"].items())
        for p in report["policies"]
        if p["kinds_seen"]
    ]
    lines += ["", "Key-exchange kinds seen:", "", *seen] if seen else []
    lines += ["", "| Config | Image | Policy | Observed handshake |", "|---|---|---|---|"]
    for c in report["cells"]:
        lines.append(
            f"| {c['config_id']} | `{c['image_ref']}` | {c['policy']} | {c['statement']}: {c['reason']} |"
        )
    if report["obsolete_groups"]:
        lines += ["", "### Obsolete draft groups (0x6399 / 0x639A)", ""]
        lines += [
            f"- {f['config_id']} on `{f['image_ref']}`: {_flag_text(f)}" for f in report["obsolete_groups"]
        ]
    lines += ["", DISCLAIMER, ""]
    return lines
