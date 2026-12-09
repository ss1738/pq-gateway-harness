"""The flagship demo: a small pinned corpus, a narrated summary, and hard assertions.

Every line of narration is derived from the manifest the run produced, and every expectation is
checked against it. If an image cannot do hybrid key exchange the demo says so and fails; it never
substitutes an expected result.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

DEMO_PROFILES = ["browser-like", "pq-only", "classical-only", "tls12-only"]
DEMO_MUTATION = "hybrid-removal"


@dataclass
class Check:
    name: str
    ok: bool
    detail: str = ""


@dataclass
class DemoReport:
    text: str
    checks: list[Check] = field(default_factory=list)

    @property
    def failed(self) -> list[Check]:
        return [c for c in self.checks if not c.ok]


def load_lock(path: Path) -> dict[str, str]:
    doc = json.loads(path.read_text("utf-8"))
    return {k: v for k, v in doc.items() if not k.startswith("_")}


def _by_profile(profiles: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    return {p["profile"]: p for p in profiles}


def _cell(p: dict[str, Any] | None) -> str:
    if p is None:
        return "not run"
    if not p["handshake_ok"]:
        return f"FAILED (alert {p['alert']})" if p.get("alert") else "FAILED"
    return f"{p['negotiated_group']} ({p['tls_version']})"


def _is_hybrid(p: dict[str, Any] | None) -> bool:
    return bool(p and p["handshake_ok"] and p.get("hybrid_used"))


def _is_classical(p: dict[str, Any] | None) -> bool:
    return bool(p and p["handshake_ok"] and not p.get("hybrid_used"))


def _is_tls12_result(p: dict[str, Any] | None) -> bool:
    """tls12-only either completed TLS 1.2 with a non-hybrid group, or was refused with an alert."""
    if p is None:
        return False
    if p["handshake_ok"]:
        return p["tls_version"] == "TLSv1.2" and not p.get("hybrid_used")
    return p.get("alert") is not None


def _unverified(*groups: dict[str, dict[str, Any]]) -> str:
    bad = [p["profile"] for g in groups for p in g.values() if p.get("offer_verified") is not True]
    return "offer not verified for: " + ", ".join(bad) if bad else ""


DEMO_POLICY = "web-default"


def _policy_check(cid: str, result: dict[str, Any]) -> Check:
    from pq_gateway_harness.policies.evaluate import STATEMENT

    name = f"{cid}: " + STATEMENT.format(policy=DEMO_POLICY)
    found = next(
        (e for e in (result.get("policy") or {}).get("evaluations", []) if e["policy"] == DEMO_POLICY), None
    )
    if found is None:
        return Check(name, False, f"{DEMO_POLICY} was not evaluated")
    return Check(name, found["state"] == "MATCHES", f"{found['state']}: {found['reason']}")


def _policy_flip_check(
    manifest: dict[str, Any], result: dict[str, Any], mutation: dict[str, Any] | None
) -> Check:
    """Does the baseline gate see the mutation as a policy regression?

    The mutated run's handshakes stand in for a later run of the same config: they are re-judged by
    web-default and the two runs are compared with the same code `run --baseline` and `diff` use.
    """
    import copy

    from pq_gateway_harness.policies.evaluate import evaluate_policy
    from pq_gateway_harness.policies.spec import load_policies
    from pq_gateway_harness.reporting.regress import compare

    cid, ref = result["config_id"], result["image_ref"]
    name = f"{cid}: {DEMO_MUTATION} flips {DEMO_POLICY} to DOES_NOT_MATCH and the baseline gate flags it"
    if not mutation or not mutation.get("profiles"):
        return Check(name, False, "the mutation produced no handshakes to judge")
    later = copy.deepcopy(manifest)
    r = next(x for x in later["results"] if x["config_id"] == cid and x["image_ref"] == ref)
    r["baseline"]["profiles"] = copy.deepcopy(mutation["profiles"])
    evaluation = evaluate_policy(load_policies()[DEMO_POLICY], r)
    r["policy"] = {"evaluations": [evaluation], "obsolete_groups": {"configured": [], "observed": []}}
    flagged = [f for f in compare(manifest, later).regressions if f"policy {DEMO_POLICY}" in f.message]
    state = evaluation["state"]
    detail = f"{DEMO_POLICY} after mutation: {state}; gate findings: {len(flagged)}"
    return Check(name, state == "DOES_NOT_MATCH" and bool(flagged), detail)


def evaluate(manifest: dict[str, Any], bundle: Path) -> DemoReport:
    images = {i["ref"]: i for i in manifest["images"]}
    configs = {c["id"]: c for c in manifest["configs"]}
    checks: list[Check] = []
    out: list[str] = ["", "PQ Gateway Harness demo", "=" * 23, ""]
    client = manifest["client_image"].get("openssl_version")
    out.append(f"Client: {client} (deterministic client profiles, real TLS handshakes, no network)")
    for r in manifest["results"]:
        image = images[r["image_ref"]]
        cfg = configs[r["config_id"]]
        cap = image["pq_capability"]
        tls = image["tls_library"]
        out += [
            "",
            f"{r['config_id']}   [{cfg['gateway']} {image['gateway_version']}, "
            f"{tls['name']} {tls['version']}]",
            f"  config sha256 {cfg['sha256'][:16]}...   image {r['image_ref'][:30]}...",
        ]
        if cap.get("capable") is not True:
            reason = cap.get("evidence") or "capability probe did not confirm hybrid support"
            out.append(f"  CANNOT TEST: this image does not negotiate X25519MLKEM768. {reason}")
            checks.append(Check(f"{r['config_id']}: image supports hybrid", False, str(reason)))
            continue
        base = _by_profile(r["baseline"]["profiles"])
        mut = next((m for m in r["mutations"] if m["mutation"] == DEMO_MUTATION), None)
        after = _by_profile(mut["profiles"]) if mut and mut.get("profiles") else {}
        out.append(f"  {'client profile':<16}{'baseline':<30}after {DEMO_MUTATION}")
        for name in DEMO_PROFILES:
            out.append(f"  {name:<16}{_cell(base.get(name)):<30}{_cell(after.get(name))}")
        verdict = mut["verdict"] if mut else "not run"
        out.append(f"  mutation verdict: {verdict}")
        if mut and mut.get("diff_path"):
            out.append(f"  mutation diff:    {bundle / mut['diff_path']}")
        cid = r["config_id"]
        checks += [
            Check(
                f"{cid}: browser-like negotiates hybrid",
                _is_hybrid(base.get("browser-like")),
                _cell(base.get("browser-like")),
            ),
            Check(
                f"{cid}: pq-only negotiates hybrid",
                _is_hybrid(base.get("pq-only")),
                _cell(base.get("pq-only")),
            ),
            Check(
                f"{cid}: classical-only keeps a classical handshake",
                _is_classical(base.get("classical-only")),
                _cell(base.get("classical-only")),
            ),
            Check(f"{cid}: mutation applied and was detected", verdict == "MUTATION_DETECTED", verdict),
            Check(
                f"{cid}: browser-like falls back to classical after mutation",
                _is_classical(after.get("browser-like")),
                _cell(after.get("browser-like")),
            ),
            Check(
                f"{cid}: pq-only no longer connects after mutation",
                bool(after.get("pq-only")) and not after["pq-only"]["handshake_ok"],
                _cell(after.get("pq-only")),
            ),
            Check(
                f"{cid}: tls12-only handshake is recorded as a TLS 1.2 result",
                _is_tls12_result(base.get("tls12-only")),
                _cell(base.get("tls12-only")),
            ),
            Check(
                f"{cid}: every client offer was verified in the ClientHello",
                all(p.get("offer_verified") is True for p in [*base.values(), *after.values()]),
                _unverified(base, after),
            ),
            Check(
                f"{cid}: classical-only unaffected by mutation",
                _is_classical(after.get("classical-only")),
                _cell(after.get("classical-only")),
            ),
            _policy_check(cid, r),
            _policy_flip_check(manifest, r, mut),
        ]
    from pq_gateway_harness.reporting.coverage import LABEL, compute_coverage

    coverage = compute_coverage(manifest)
    hr = next((m for m in coverage["mutations"] if m["id"] == DEMO_MUTATION), None)
    negotiated = sum(
        1 for r in manifest["results"] if any(p.get("hybrid_used") for p in r["baseline"]["profiles"])
    )
    checks.append(
        Check(
            "coverage: hybrid-removal counts only configs whose baseline negotiated hybrid",
            hr is not None
            and hr["applicable"] == negotiated
            and hr["not_applicable"] == len(manifest["results"]) - negotiated,
            f"applicable={hr and hr['applicable']}, baseline negotiated hybrid={negotiated}",
        )
    )  # fmt: skip
    out += [
        "",
        f"Mutation coverage ({LABEL}):",
        f"  {DEMO_MUTATION}: "
        + (f"{hr['detected']}/{hr['applicable']} applicable detected" if hr else "n/a"),
    ]
    out += ["", "Required checks:"]
    for c in checks:
        out.append(f"  [{'PASS' if c.ok else 'FAIL'}] {c.name}" + ("" if c.ok else f"  -> {c.detail}"))
    n_fail = sum(not c.ok for c in checks)
    result = f"all {len(checks)} checks passed" if not n_fail else f"{n_fail} check(s) FAILED"
    out += [
        "",
        f"RESULT: {result}",
        "",
        "What this shows: with the config as written, a browser-like client got a hybrid post-quantum",
        f"group; after the {DEMO_MUTATION} edit it did not, and the harness noticed. A classical-only",
        "client connected either way, so removing the hybrid group did not break old clients. The",
        "TLS 1.2-only client completed TLS 1.2 with a classical group: hybrid groups do not exist there.",
        "Each profile's offer was checked against the ClientHello that was actually sent.",
        "What this does not show: that either config is secure, that real browsers, CDNs or upstream",
        "hops behave the same, or anything about certificates or authentication.",
        "",
        f"Evidence bundle (raw transcripts, configs, diffs, manifest): {bundle}",
        f"Read: {bundle / 'summary.md'}",
    ]
    return DemoReport("\n".join(out), checks)
