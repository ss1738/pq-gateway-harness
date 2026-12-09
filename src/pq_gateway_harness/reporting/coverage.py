"""Mutation coverage: how well this harness noticed the changes it made.

This is a harness-quality metric, NOT a security score. It says how many of the controlled changes the
harness saw, among the cases where the change could be tested at all. A high number does not mean a
config is secure, and a low one does not mean it is insecure.

Rules (docs/mutations.md):

* A cell is *applicable* only if the mutation applied, the baseline started and the mutated config
  could be compared. For hybrid-removal that also requires that the baseline negotiated hybrid.
* Applicable cells are DETECTED or NOT_DETECTED. They are the whole denominator.
* Everything else is NOT_APPLICABLE with a reason. It is never a pass and never a miss, and it is
  never in the denominator.
"""

from __future__ import annotations

from collections import Counter
from typing import Any

from pq_gateway_harness.mutations.catalog import MUTATIONS

COVERAGE_SCHEMA_VERSION = "1.0"
LABEL = "harness-quality metric, not a security score"

NOT_APPLICABLE_REASONS = {
    "NOT_APPLIED": "the mutation could not be applied to this config",
    "NO_PQ_TO_LOSE": "the baseline negotiated no hybrid group, so there was no PQ protection to remove",
    "BASELINE_NOT_STARTED": "the baseline config did not start, so there is nothing to compare with",
    "NO_OBSERVABLE_BASELINE": (
        "no client profile completed a baseline handshake, so no outcome could change; "
        "add a client profile the config accepts (for example tls12-only for a TLS 1.2-only config)"
    ),
    "SHADOWED": "the change is overridden by another setting in the config, so it cannot take effect",
    "MUTATED_NOT_STARTED": "the mutated config did not start although it was not meant to break",
    "OTHER": "the mutation produced no comparable result",
}


def _refine_not_detected(result: dict[str, Any], m: dict[str, Any]) -> tuple[str, str, str] | None:
    """A NOT_DETECTED that was never observable is not a miss. Applies only to non-breaking mutations,
    and only when the baseline gives the mutation nothing to change."""
    profiles = result["baseline"]["profiles"]
    if m["mutation"] == "classical-first" and not any(p.get("hybrid_used") for p in profiles):
        # Reordering demotes the PQ group; a baseline that negotiated no hybrid had none to demote.
        # A baseline that DID negotiate hybrid stays NOT_DETECTED: that is a genuine miss.
        return "NOT_APPLICABLE", "NO_PQ_TO_LOSE", "the baseline negotiated no hybrid group to demote"
    registered = MUTATIONS.get(m["mutation"])
    breaks_config = registered.breaks_config if registered else False  # judged on rejection, not handshakes
    if not breaks_config and not any(p.get("handshake_ok") for p in profiles):
        return "NOT_APPLICABLE", "NO_OBSERVABLE_BASELINE", "no profile completed a baseline handshake"
    return None


def classify_cell(result: dict[str, Any], m: dict[str, Any]) -> tuple[str, str | None, str]:
    """(state, not-applicable reason code, detail) for one result x mutation."""
    verdict = m["verdict"]
    if m.get("shadowed") and verdict == "MUTATION_INVALID" and result["baseline"]["start"]["started"]:
        return "NOT_APPLICABLE", "SHADOWED", m["shadowed"]
    if verdict == "MUTATION_DETECTED":
        return "DETECTED", None, m.get("reason", "")
    if verdict == "MUTATION_NOT_DETECTED":
        refined = _refine_not_detected(result, m)
        return refined or ("NOT_DETECTED", None, m.get("reason", ""))
    if verdict == "BASELINE_NOT_STARTABLE" or not result["baseline"]["start"]["started"]:
        return "NOT_APPLICABLE", "BASELINE_NOT_STARTED", m.get("reason", "")
    if not m.get("applied"):
        return "NOT_APPLICABLE", "NOT_APPLIED", m.get("reason") or m.get("note", "")
    baseline_hybrid = any(p.get("hybrid_used") for p in result["baseline"]["profiles"])
    if m["mutation"] == "hybrid-removal" and not baseline_hybrid:
        return "NOT_APPLICABLE", "NO_PQ_TO_LOSE", m.get("reason", "")
    start = m.get("start")
    if start is not None and not start.get("started"):
        return "NOT_APPLICABLE", "MUTATED_NOT_STARTED", m.get("reason", "")
    return "NOT_APPLICABLE", "OTHER", m.get("reason", "")


def _outcome(p: dict[str, Any]) -> tuple[Any, Any, Any]:
    return (p.get("handshake_ok"), p.get("negotiated_group"), p.get("tls_version"))


def _describe(p: dict[str, Any]) -> str:
    return (
        f"{p.get('tls_version')} {p.get('negotiated_group')}" if p.get("handshake_ok") else "handshake failed"
    )


def _effects(result: dict[str, Any], m: dict[str, Any], state: str) -> list[dict[str, Any]]:
    """Per profile: did this mutation change the observed outcome? Only for applicable cells."""
    if state not in ("DETECTED", "NOT_DETECTED"):
        return []
    base = {p["profile"]: p for p in result["baseline"]["profiles"]}
    out: list[dict[str, Any]] = []
    if m.get("detected_via") == "config_start_failed" or (m.get("start") and not m["start"]["started"]):
        for name, p in base.items():  # the gateway rejected the config: every profile lost its handshake
            out.append(
                {"profile": name, "changed": True, "via": "config_start_failed",
                 "baseline": _describe(p), "mutated": "config rejected"}
            )  # fmt: skip
        return out
    mutated = {p["profile"]: p for p in m.get("profiles", [])}
    for name, p in base.items():
        q = mutated.get(name)
        if q is None:
            continue
        out.append(
            {"profile": name, "changed": _outcome(p) != _outcome(q), "via": "client_behaviour",
             "baseline": _describe(p), "mutated": _describe(q)}
        )  # fmt: skip
    return out


def compute_coverage(manifest: dict[str, Any]) -> dict[str, Any]:
    sha = {c["id"]: c["sha256"] for c in manifest["configs"]}
    recorded = recomputed = 0
    cells: list[dict[str, Any]] = []
    effects: list[dict[str, Any]] = []
    descriptions: dict[str, str] = {}
    for r in manifest["results"]:
        for m in r["mutations"]:
            descriptions.setdefault(m["mutation"], m.get("description", ""))
            if "coverage_state" in m:  # written at run time; older bundles are recomputed below
                state, reason = m["coverage_state"], m.get("coverage_reason")
                detail = m.get("reason", "")
                recorded += 1
            else:
                state, reason, detail = classify_cell(r, m)
                recomputed += 1
            cells.append(
                {"config_id": r["config_id"], "config_sha256": sha.get(r["config_id"]),
                 "image_ref": r["image_ref"], "mutation": m["mutation"], "state": state,
                 "not_applicable_reason": reason, "detail": detail}
            )  # fmt: skip
            for e in _effects(r, m, state):
                effects.append(
                    {"config_id": r["config_id"], "image_ref": r["image_ref"], "mutation": m["mutation"], **e}
                )
    mutations: list[dict[str, Any]] = []
    for mid in sorted({c["mutation"] for c in cells}):
        mine = [c for c in cells if c["mutation"] == mid]
        count = Counter(c["state"] for c in mine)
        reasons = Counter(c["not_applicable_reason"] for c in mine if c["state"] == "NOT_APPLICABLE")
        applicable = count["DETECTED"] + count["NOT_DETECTED"]
        mutations.append(
            {"id": mid, "description": descriptions[mid], "cells": len(mine), "applicable": applicable,
             "detected": count["DETECTED"], "not_detected": count["NOT_DETECTED"],
             "not_applicable": count["NOT_APPLICABLE"],
             "not_applicable_by_reason": dict(sorted(reasons.items())),
             "detection_rate": round(count["DETECTED"] / applicable, 4) if applicable else None}
        )  # fmt: skip
    total = Counter(c["state"] for c in cells)
    applicable = total["DETECTED"] + total["NOT_DETECTED"]
    return {
        "coverage_schema_version": COVERAGE_SCHEMA_VERSION,
        "label": LABEL,
        "run_id": manifest.get("run", {}).get("id", ""),
        "derived_from": "manifest" if not recomputed else ("recomputed" if not recorded else "mixed"),
        "note": "Not applicable cells are never counted as passes or misses and are not in the denominator.",
        "totals": {
            "cells": len(cells),
            "applicable": applicable,
            "detected": total["DETECTED"],
            "not_detected": total["NOT_DETECTED"],
            "not_applicable": total["NOT_APPLICABLE"],
            "detection_rate": round(total["DETECTED"] / applicable, 4) if applicable else None,
        },  # fmt: skip
        "mutations": mutations,
        "cells": cells,
        "profile_effects": effects,
    }


# ---- rendering ---------------------------------------------------------------------------


def _ratio(m: dict[str, Any]) -> str:
    return f"{m['detected']}/{m['applicable']}" if m["applicable"] else "n/a"


def _na_text(m: dict[str, Any]) -> str:
    if not m["not_applicable"]:
        return "0"
    parts = ", ".join(f"{n} {k.lower().replace('_', ' ')}" for k, n in m["not_applicable_by_reason"].items())
    return f"{m['not_applicable']} ({parts})"


def render_terminal_coverage(cov: dict[str, Any]) -> str:
    rows = [("MUTATION", "DETECTED/APPLICABLE", "NOT DETECTED", "NOT APPLICABLE")]
    for m in cov["mutations"]:
        rows.append((m["id"], _ratio(m), str(m["not_detected"]), _na_text(m)))
    widths = [max(len(r[i]) for r in rows) for i in range(3)]
    out = [f"MUTATION COVERAGE ({LABEL})"]
    out += ["  ".join(c.ljust(widths[i]) for i, c in enumerate(r[:3])).rstrip() + "  " + r[3] for r in rows]
    t = cov["totals"]
    out.append(
        f"overall: {t['detected']} detected of {t['applicable']} applicable; "
        f"{t['not_detected']} not detected; "
        f"{t['not_applicable']} not applicable (never counted as a pass or a miss)."
    )
    changed = [e for e in cov["profile_effects"] if e["changed"]]
    if changed:
        out.append("mutations that changed an observed outcome (profiles affected), per config on image:")
        grouped: dict[tuple[str, str], dict[str, set[str]]] = {}
        for e in changed:
            grouped.setdefault((e["config_id"], e["image_ref"]), {}).setdefault(e["mutation"], set()).add(
                e["profile"]
            )
        for (cid, image), by_mutation in grouped.items():
            items = ", ".join(f"{m} ({len(p)})" for m, p in sorted(by_mutation.items()))
            out.append(f"  {cid} on {image}: {items}")
        out.append("  per-profile before/after is in summary.md and coverage.json")
    return "\n".join(out)


def render_markdown_coverage(cov: dict[str, Any]) -> list[str]:
    t = cov["totals"]
    lines = [
        "",
        "## Mutation coverage",
        "",
        f"**This is a {LABEL}.** It shows how well the harness noticed the changes it made, among the cases "
        "where a change could be tested. It says nothing about whether a config is secure.",
        "",
        "| Mutation | Applicable | Detected | Not detected | Not applicable |",
        "|---|---|---|---|---|",
    ]
    for m in cov["mutations"]:
        lines.append(
            f"| `{m['id']}` | {m['applicable']} | {m['detected']} | {m['not_detected']} | {_na_text(m)} |"
        )
    lines += [
        "",
        f"Overall: **{t['detected']} of {t['applicable']}** applicable cells detected; "
        f"{t['not_applicable']} not applicable. Not applicable is never counted as a pass or a miss: "
        "it means the change could not be tested (it did not apply, the baseline did not start, or there was "
        "no PQ protection to lose).",
    ]
    reasons = sorted({c["not_applicable_reason"] for c in cov["cells"] if c["state"] == "NOT_APPLICABLE"})
    if reasons:
        lines += ["", "Not applicable reasons:", ""]
        lines += [f"- `{r}`: {NOT_APPLICABLE_REASONS[r]}" for r in reasons]
    lines += ["", "### Which mutations changed an observed outcome", ""]
    lines.append(
        "Only client profiles whose outcome changed are listed, grouped by config. A config with no entry "
        "had no mutation that changed any profile."
    )
    grouped: dict[tuple[str, str], list[dict[str, Any]]] = {}
    for e in cov["profile_effects"]:
        if e["changed"]:
            grouped.setdefault((e["config_id"], e["image_ref"]), []).append(e)
    for (cid, image), rows in grouped.items():
        lines += [
            "",
            f"**{cid}** on `{image}`",
            "",
            "| Mutation | Profile | Baseline | Mutated |",
            "|---|---|---|---|",
        ]
        lines += [f"| `{e['mutation']}` | {e['profile']} | {e['baseline']} | {e['mutated']} |" for e in rows]
    if not grouped:
        lines += ["", "_No mutation changed any profile's outcome._"]
    return lines


def diff_coverage(a: dict[str, Any], b: dict[str, Any], verbose: bool = False) -> list[dict[str, Any]]:
    """Coverage changes between two runs, per config x image x mutation, joined on the config hash.

    Cells present in only one run (a different mutation set or config set) are one summary line per
    side unless `verbose`, which lists each."""

    def index(cov: dict[str, Any]) -> dict[tuple[str, str, str], dict[str, Any]]:
        return {(c["config_sha256"], c["image_ref"], c["mutation"]): c for c in cov["cells"]}

    ia, ib = index(a), index(b)
    changes: list[dict[str, Any]] = []
    only: dict[str, list[str]] = {"A": [], "B": []}  # mutation ids of cells present in one run only
    for key in sorted(set(ia) | set(ib), key=str):
        ca, cb = ia.get(key), ib.get(key)
        label = f"{(cb or ca)['config_id']} on {key[1]}: {key[2]}"  # type: ignore[index]
        if ca is None or cb is None:
            side = "B" if cb else "A"
            if verbose:
                changes.append({"subject": label, "change": f"coverage cell only in run {side}"})
            else:
                only[side].append(key[2])
            continue
        sa = ca["state"] + (f" ({ca['not_applicable_reason']})" if ca["not_applicable_reason"] else "")
        sb = cb["state"] + (f" ({cb['not_applicable_reason']})" if cb["not_applicable_reason"] else "")
        if sa != sb:
            changes.append({"subject": label, "change": "mutation coverage", "from": sa, "to": sb})
    for side, mutations in only.items():
        if mutations:
            changes.append(
                {"subject": f"{len(mutations)} coverage cells", "change": f"present only in run {side}",
                 "detail": f"mutations: {', '.join(sorted(set(mutations)))}. Use --verbose to list cells."}
            )  # fmt: skip
    ta, tb = a["totals"], b["totals"]
    if (ta["detected"], ta["applicable"]) != (tb["detected"], tb["applicable"]):
        changes.append(
            {"subject": "overall", "change": "mutation coverage totals",
             "from": f"{ta['detected']}/{ta['applicable']}", "to": f"{tb['detected']}/{tb['applicable']}"}
        )  # fmt: skip
    return changes
