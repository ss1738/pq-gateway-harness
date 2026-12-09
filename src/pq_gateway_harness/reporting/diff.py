"""Compare two runs and list behavioural changes."""

from __future__ import annotations

from typing import Any

from pq_gateway_harness.reporting.coverage import compute_coverage, diff_coverage
from pq_gateway_harness.reporting.gate import policy_changes
from pq_gateway_harness.reporting.regress import config_keys


def _index(manifest: dict[str, Any]) -> dict[tuple[str, str], dict[str, Any]]:
    sha = {c["id"]: c["sha256"] for c in manifest["configs"]}
    return {(sha[r["config_id"]], r["image_ref"]): r for r in manifest["results"]}


def _profile_view(result: dict[str, Any]) -> dict[str, str]:
    return {
        p["profile"]: (
            f"{p['tls_version']} {p['negotiated_group']}" if p["handshake_ok"] else "handshake failed"
        )
        for p in result["baseline"]["profiles"]
    }


def diff_runs(a: dict[str, Any], b: dict[str, Any], verbose: bool = False) -> list[dict[str, Any]]:
    """Changes from run a to run b, keyed by config content hash and image reference."""
    ia, ib = _index(a), _index(b)
    changes: list[dict[str, Any]] = []
    names = {c["sha256"]: c["id"] for c in a["configs"] + b["configs"]}
    for key in sorted(set(ia) | set(ib)):
        label = f"{names.get(key[0], key[0][:12])} on {key[1]}"
        if key not in ia or key not in ib:
            changes.append({"subject": label, "change": "only in " + ("run B" if key in ib else "run A")})
            continue
        ra, rb = ia[key], ib[key]
        if ra["baseline"]["verdicts"] != rb["baseline"]["verdicts"]:
            changes.append(
                {
                    "subject": label,
                    "change": "baseline verdicts",
                    "from": ra["baseline"]["verdicts"],
                    "to": rb["baseline"]["verdicts"],
                }
            )
        pa, pb = _profile_view(ra), _profile_view(rb)
        for profile in sorted(set(pa) | set(pb)):
            if pa.get(profile) != pb.get(profile):
                changes.append(
                    {
                        "subject": label,
                        "change": f"client {profile}",
                        "from": pa.get(profile),
                        "to": pb.get(profile),
                    }
                )
        for c in policy_changes(ra, rb):
            changes.append(
                {
                    "subject": label,
                    "change": f"policy {c['policy']}",
                    "from": c["from"],
                    "to": c["to"],
                    "policy_regression": c["regression"],
                }
            )
        ma = {m["mutation"]: m["verdict"] for m in ra["mutations"]}
        mb = {m["mutation"]: m["verdict"] for m in rb["mutations"]}
        for mutation in sorted(set(ma) | set(mb)):
            if ma.get(mutation) != mb.get(mutation):
                changes.append(
                    {
                        "subject": label,
                        "change": f"mutation {mutation}",
                        "from": ma.get(mutation),
                        "to": mb.get(mutation),
                    }
                )
    changes += _edited_config_policy_changes(a, b, ia, ib)
    ima = {i["ref"]: i for i in a["images"]}
    for image in b["images"]:
        old = ima.get(image["ref"])
        if old and old["id"] != image["id"]:
            changes.append(
                {
                    "subject": image["ref"],
                    "change": "image content changed",
                    "from": old["id"],
                    "to": image["id"],
                }
            )
    changes += diff_coverage(compute_coverage(a), compute_coverage(b), verbose)
    return changes


def _edited_config_policy_changes(
    a: dict[str, Any],
    b: dict[str, Any],
    ia: dict[tuple[str, str], dict[str, Any]],
    ib: dict[tuple[str, str], dict[str, Any]],
) -> list[dict[str, Any]]:
    """Policy changes for a config that was edited between the runs.

    The main comparison keys results by content hash, so an edited config shows up as present in only
    one run. The baseline gate pairs configs by explicit id or file name instead; policy changes use
    the same pairing here, so the edit that stops a config matching a policy is not hidden.
    """
    key_a, key_b = config_keys(a), config_keys(b)
    sha_a = {c["sha256"]: key_a[c["id"]] for c in a["configs"]}
    sha_b = {c["sha256"]: key_b[c["id"]] for c in b["configs"]}
    only_a = {(sha_a[s], ref): ia[(s, ref)] for (s, ref) in ia if (s, ref) not in ib}
    only_b = {(sha_b[s], ref): ib[(s, ref)] for (s, ref) in ib if (s, ref) not in ia}
    out = []
    for key in sorted(set(only_a) & set(only_b)):
        for c in policy_changes(only_a[key], only_b[key]):
            out.append(
                {
                    "subject": f"{key[0]} on {key[1]} (config edited between the runs)",
                    "change": f"policy {c['policy']}",
                    "from": c["from"],
                    "to": c["to"],
                    "policy_regression": c["regression"],
                }
            )
    return out


def render_diff(changes: list[dict[str, Any]]) -> str:
    if not changes:
        return "No behavioural differences between the two runs."
    lines = []
    for c in changes:
        if c.get("detail"):
            detail = f": {c['detail']}"
        else:
            detail = f": {c['from']} -> {c['to']}" if "from" in c else ""
        flag = "  [POLICY REGRESSION]" if c.get("policy_regression") else ""
        lines.append(f"- {c['subject']}: {c['change']}{detail}{flag}")
    return "\n".join(lines)
