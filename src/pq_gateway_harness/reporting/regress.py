"""Compare a run against a baseline run and classify changes as regressions or not.

A regression is a change for the worse in what the tests observed. It says nothing about
whether either run's configuration is secure.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import PurePath
from typing import Any

from pq_gateway_harness.reporting.gate import policy_changes

HYBRID = "PQ_HYBRID_NEGOTIATED"
FALLBACK = "CLASSICAL_FALLBACK_PRESERVED"
FAILED = {"CONFIG_VALIDATION_ERROR", "CONFIG_START_FAILED", "TEST_ENVIRONMENT_ERROR", "ORIGIN_START_FAILED"}
ORIGIN_HYBRID = "ORIGIN_LEG_HYBRID"
SPLIT = "CLIENT_HYBRID_ORIGIN_NOT_HYBRID"


@dataclass
class Finding:
    kind: str  # regression | improvement | info
    subject: str
    message: str

    def as_dict(self) -> dict[str, str]:
        return {"kind": self.kind, "subject": self.subject, "message": self.message}


@dataclass
class Comparison:
    findings: list[Finding] = field(default_factory=list)

    @property
    def regressions(self) -> list[Finding]:
        return [f for f in self.findings if f.kind == "regression"]


def config_keys(manifest: dict[str, Any]) -> dict[str, str]:
    """Map config id -> a key that survives edits to the config.

    An explicit manifest id is stable. A content-hash id changes whenever the file changes, so the
    file name is used instead (unless two configs share a name, in which case only the id matches).
    """
    names: dict[str, int] = {}
    for c in manifest["configs"]:
        names[PurePath(c["path"]).name] = names.get(PurePath(c["path"]).name, 0) + 1
    keys: dict[str, str] = {}
    for c in manifest["configs"]:
        name = PurePath(c["path"]).name
        explicit = c["id"] != c["content_id"]
        keys[c["id"]] = c["id"] if explicit or names[name] > 1 else name
    return keys


def _index(manifest: dict[str, Any]) -> dict[tuple[str, str], dict[str, Any]]:
    keys = config_keys(manifest)
    return {(keys[r["config_id"]], r["image_ref"]): r for r in manifest["results"]}


def _profiles(result: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {p["profile"]: p for p in result["baseline"]["profiles"]}


def compare(baseline: dict[str, Any], current: dict[str, Any]) -> Comparison:
    out = Comparison()
    old, new = _index(baseline), _index(current)
    for key in sorted(set(old) | set(new)):
        subject = f"{key[0]} on {key[1]}"
        if key not in new:
            out.findings.append(
                Finding("regression", subject, "present in the baseline but not tested in this run")
            )
            continue
        if key not in old:
            out.findings.append(Finding("info", subject, "new: not in the baseline, nothing to compare"))
            continue
        _compare_result(out, subject, old[key], new[key])
        _compare_policies(out, subject, old[key], new[key])
    _compare_environment(out, baseline, current)
    return out


def _compare_result(out: Comparison, subject: str, a: dict[str, Any], b: dict[str, Any]) -> None:
    va, vb = set(a["baseline"]["verdicts"]), set(b["baseline"]["verdicts"])
    if va & FAILED == set() and vb & FAILED:
        cat = (b["baseline"]["start"].get("failure") or {}).get("category", "unknown")
        out.findings.append(
            Finding("regression", subject, f"started in the baseline, now {sorted(vb & FAILED)[0]} ({cat})")
        )
        return
    if va & FAILED and not vb & FAILED:
        out.findings.append(Finding("improvement", subject, "did not start in the baseline, now starts"))
    if ORIGIN_HYBRID in va and ORIGIN_HYBRID not in vb:
        out.findings.append(Finding("regression", subject, "lost: origin-leg hybrid key exchange"))
    if SPLIT in vb and SPLIT not in va:
        out.findings.append(
            Finding("regression", subject, "client hybrid with a classical origin leg (split)")
        )
    for verdict, what in ((HYBRID, "hybrid key exchange negotiated"), (FALLBACK, "classical fallback")):
        if verdict == FALLBACK and verdict in va and "CLASSICAL_FALLBACK_NOT_TESTED" in vb:
            msg = "classical fallback is no longer tested (client matrix or client changed)"
            out.findings.append(Finding("info", subject, msg))
        elif verdict in va and verdict not in vb:
            out.findings.append(Finding("regression", subject, f"lost: {what}"))
        elif verdict in vb and verdict not in va and not va & FAILED:
            out.findings.append(Finding("improvement", subject, f"gained: {what}"))
    pa, pb = _profiles(a), _profiles(b)
    for name in sorted(set(pa) & set(pb)):
        ga, gb = pa[name].get("negotiated_group"), pb[name].get("negotiated_group")
        if pa[name]["handshake_ok"] and not pb[name]["handshake_ok"]:
            out.findings.append(Finding("regression", subject, f"client {name}: handshake now fails"))
        elif ga != gb and pa[name]["handshake_ok"] and pb[name]["handshake_ok"]:
            out.findings.append(Finding("info", subject, f"client {name}: group changed {ga} -> {gb}"))
    ma = {m["mutation"]: m["verdict"] for m in a["mutations"]}
    mb = {m["mutation"]: m["verdict"] for m in b["mutations"]}
    for name, was in sorted(ma.items()):
        now = mb.get(name)
        # INVALID / BASELINE_NOT_STARTABLE are consequences of a change already reported above.
        if was == "MUTATION_DETECTED" and now == "MUTATION_NOT_DETECTED":
            out.findings.append(
                Finding("regression", subject, f"mutation {name}: no longer detected ({now})")
            )
        elif was != "MUTATION_DETECTED" and now == "MUTATION_DETECTED":
            out.findings.append(Finding("improvement", subject, f"mutation {name}: now detected"))


def _compare_policies(out: Comparison, subject: str, a: dict[str, Any], b: dict[str, Any]) -> None:
    """MATCHES -> DOES_NOT_MATCH is a regression. Anything that leaves nothing observed is not."""
    for c in policy_changes(a, b):
        pid, was, now = c["policy"], c["from"], c["to"]
        if c["regression"]:
            same = c["versions"][0] == c["versions"][1]
            note = "" if same else f" (policy definition changed: v{c['versions'][0]} -> v{c['versions'][1]})"
            msg = f"policy {pid}: the observed handshake matched before and now does not: {c['reason']}{note}"
            out.findings.append(Finding("regression", subject, msg))
        elif was == "DOES_NOT_MATCH" and now == "MATCHES":
            out.findings.append(Finding("improvement", subject, f"policy {pid}: now matches"))
        elif was is None:
            out.findings.append(Finding("info", subject, f"policy {pid}: newly evaluated ({now})"))
        elif now is None:
            out.findings.append(
                Finding("info", subject, f"policy {pid}: evaluated in the baseline, not in this run")
            )
        elif now == "NOT_EVALUATED" or was == "NOT_EVALUATED":
            out.findings.append(
                Finding("info", subject, f"policy {pid}: {was} -> {now} (nothing was observed)")
            )
        elif was != now:
            out.findings.append(Finding("info", subject, f"policy {pid}: {was} -> {now}"))


def _compare_environment(out: Comparison, a: dict[str, Any], b: dict[str, Any]) -> None:
    """Changes in what was tested with. These explain differences; they are not regressions."""
    old = {i["ref"]: i for i in a["images"]}
    for image in b["images"]:
        prev = old.get(image["ref"])
        if prev and prev["id"] != image["id"]:
            out.findings.append(
                Finding(
                    "info",
                    image["ref"],
                    f"image content changed ({prev['gateway_version']} -> {image['gateway_version']}, "
                    f"TLS library {prev['tls_library']['version']} -> {image['tls_library']['version']})",
                )
            )
    if a["client_image"].get("openssl_version") != b["client_image"].get("openssl_version"):
        out.findings.append(
            Finding(
                "info",
                "client",
                f"TLS client changed ({a['client_image'].get('openssl_version')} -> "
                f"{b['client_image'].get('openssl_version')})",
            )
        )


def render(cmp: Comparison, baseline_run: str) -> str:
    if not cmp.findings:
        return f"Compared with baseline {baseline_run}: no differences."
    order = {"regression": 0, "improvement": 1, "info": 2}
    lines = [f"Compared with baseline {baseline_run}:"]
    for f in sorted(cmp.findings, key=lambda f: (order[f.kind], f.subject)):
        lines.append(f"  {f.kind.upper():<11} {f.subject}: {f.message}")
    n = len(cmp.regressions)
    lines.append(f"{n} regression(s). A regression is a worse test outcome, not a security finding.")
    return "\n".join(lines)
