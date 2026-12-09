"""`verify`: re-read a results bundle and check that it is internally consistent.

It does not re-run anything. It checks what can be checked from the files: both JSON documents match
their schemas, the manifest and coverage.json agree, files the manifest points at exist, and each
saved config still has the SHA-256 the manifest recorded.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import jsonschema

from pq_gateway_harness.reporting.coverage import classify_cell, compute_coverage
from pq_gateway_harness.reporting.policies import compute_policy_report
from pq_gateway_harness.results.schema import validate_coverage, validate_manifest, validate_policies


@dataclass
class VerifyReport:
    passed: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return not self.errors

    def check(self, ok: bool, name: str, problem: str) -> None:
        if ok:
            self.passed.append(name)
        else:
            self.errors.append(f"{name}: {problem}")


def _cells(cov: dict[str, Any]) -> dict[tuple[str, str, str], tuple[str, str | None]]:
    return {
        (c["config_id"], c["image_ref"], c["mutation"]): (c["state"], c["not_applicable_reason"])
        for c in cov["cells"]
    }


def verify_bundle(run_dir: Path) -> VerifyReport:
    report = VerifyReport()
    manifest_path = run_dir / "manifest.json"
    if not manifest_path.is_file():
        report.errors.append(f"manifest.json: not found in {run_dir}")
        return report
    manifest: dict[str, Any] = json.loads(manifest_path.read_text("utf-8"))
    try:
        validate_manifest(manifest)
        report.passed.append(f"manifest.json matches schema {manifest['schema_version']}")
    except jsonschema.ValidationError as exc:
        report.errors.append(f"manifest.json: does not match its schema: {exc.message[:160]}")
        return report

    for cfg in manifest["configs"]:  # the saved copy still hashes to what the manifest recorded
        saved = sorted((run_dir / "configs").glob(f"{cfg['id']}.*"))
        if not saved:
            report.warnings.append(f"configs/{cfg['id']}.*: not in the bundle (redacted or removed?)")
            continue
        digest = hashlib.sha256(saved[0].read_bytes()).hexdigest()
        problem = f"{saved[0].name} hashes to {digest[:12]}, the manifest says {cfg['sha256'][:12]}"
        report.check(digest == cfg["sha256"], f"config {cfg['id']} sha256", problem)

    missing: list[str] = []
    for r in manifest["results"]:
        diag = r["baseline"]["start"].get("diagnosis")
        paths = [diag["path"]] if diag and diag.get("path") else []
        paths += [m["diff_path"] for m in r["mutations"] if m.get("diff_path")]
        missing += [p for p in paths if not (run_dir / p).is_file()]
    listed = ", ".join(missing[:3])
    report.check(not missing, "referenced diagnosis and diff files exist", f"missing: {listed}")

    env_path = run_dir / "environment.json"
    if "environment" in manifest and env_path.is_file():
        same = json.loads(env_path.read_text("utf-8")) == manifest["environment"]
        report.check(same, "environment.json equals the manifest's environment", "they differ")

    verify_coverage(run_dir, manifest, report)
    verify_policies(run_dir, manifest, report)
    return report


def verify_coverage(run_dir: Path, manifest: dict[str, Any], report: VerifyReport) -> None:
    path = run_dir / "coverage.json"
    if not path.is_file():
        report.warnings.append("coverage.json: absent (a bundle from before coverage); it can be recomputed")
        return
    stored: dict[str, Any] = json.loads(path.read_text("utf-8"))
    try:
        validate_coverage(stored)
        report.passed.append("coverage.json matches its schema")
    except jsonschema.ValidationError as exc:
        report.errors.append(f"coverage.json: does not match its schema: {exc.message[:160]}")
        return
    derived = compute_coverage(manifest)
    in_file, in_manifest = _cells(stored), _cells(derived)
    diffs = [
        f"{k[0]} on {k[1]}: {k[2]}: coverage.json {in_file.get(k)} vs manifest {in_manifest.get(k)}"
        for k in sorted(set(in_file) | set(in_manifest))
        if in_file.get(k) != in_manifest.get(k)
    ]
    first = diffs[0] if diffs else ""
    problem = f"{len(diffs)} differ, e.g. {first}"
    report.check(not diffs, "coverage.json cells agree with the manifest", problem)
    same_totals = stored["totals"] == derived["totals"]
    report.check(same_totals, "coverage.json totals agree with the manifest", "the totals differ")
    if "coverage" in manifest:
        same = manifest["coverage"]["totals"] == stored["totals"]
        report.check(same, "the manifest's coverage summary equals coverage.json", "they differ")
    # The recorded state should follow from the observations in the same record. A difference is a
    # warning, not an error: the rules may have been refined since the bundle was written.
    drift = [
        f"{r['config_id']} on {r['image_ref']}: {m['mutation']}"
        for r in manifest["results"]
        for m in r["mutations"]
        if "coverage_state" in m
        and classify_cell(r, m)[:2] != (m["coverage_state"], m.get("coverage_reason"))
    ]
    if drift:
        report.warnings.append(
            f"{len(drift)} recorded coverage_state value(s) differ from today's rules applied to the same "
            f"observations (e.g. {drift[0]}); the bundle may predate a rule change"
        )


def verify_policies(run_dir: Path, manifest: dict[str, Any], report: VerifyReport) -> None:
    """policies.json must equal what the manifest's recorded evaluations add up to."""
    path = run_dir / "policies.json"
    if "policies" not in manifest and not path.is_file():
        return  # a run without policies, or a bundle from before them
    if not path.is_file():
        report.errors.append("policies.json: the manifest lists policy results but the file is absent")
        return
    stored: dict[str, Any] = json.loads(path.read_text("utf-8"))
    try:
        validate_policies(stored)
        report.passed.append("policies.json matches its schema")
    except jsonschema.ValidationError as exc:
        report.errors.append(f"policies.json: does not match its schema: {exc.message[:160]}")
        return
    derived = compute_policy_report(manifest)
    report.check(
        stored["cells"] == derived["cells"] and stored["obsolete_groups"] == derived["obsolete_groups"],
        "policies.json cells agree with the manifest",
        "the evaluations in policies.json differ from those in manifest.json",
    )
    report.check(
        stored["totals"]
        == derived["totals"]
        == (manifest.get("policies") or {}).get("totals", derived["totals"]),
        "policies.json totals agree with the manifest",
        "the totals differ",
    )
    # Re-derive each state from the same record's observed handshakes, as coverage does.
    from pq_gateway_harness.policies.evaluate import evaluate_policy
    from pq_gateway_harness.policies.spec import Policy

    defs = {d["id"]: d for d in manifest["policies"]["definitions"]} if "policies" in manifest else {}
    drift = []
    for r in manifest["results"]:
        for e in (r.get("policy") or {}).get("evaluations", []):
            d = defs.get(e["policy"])
            if not d:
                continue
            policy = Policy(
                d["id"],
                d["version"],
                d.get("description", ""),
                tuple(d["profiles"]),
                tuple(d["accept_groups"]),
            )
            if evaluate_policy(policy, r)["state"] != e["state"]:
                drift.append(f"{r['config_id']} on {r['image_ref']}: {e['policy']}")
    report.check(
        not drift,
        "recorded policy states follow from the observed handshakes",
        f"{len(drift)} differ, e.g. {drift[0] if drift else ''}",
    )
