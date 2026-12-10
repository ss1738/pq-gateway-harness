"""`gate`: judge a saved bundle against one or more named policies, with an exit code CI can use.

Exit codes: 0 every target passes; 1 at least one observed handshake does not match the policy; 2 evidence
is missing or invalid (nothing was evaluated, the ClientHello was not verified, a handshake record is gone,
the manifest does not validate, the bundle predates policy evaluation, or the policy is unknown). 2 outranks
1: when any evidence cannot be trusted the gate does not report a clean pass or a clean fail.

The gate re-reads what the run recorded. It starts nothing and never turns a missing observation into a pass.
A policy describes the key-exchange parameters of an observed handshake; it is not a compliance statement.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import jsonschema

from pq_gateway_harness.results.schema import validate_manifest

PASS, FAIL, MISSING = "PASS", "FAIL", "MISSING"
EXIT_PASS, EXIT_FAIL, EXIT_EVIDENCE = 0, 1, 2
FIRST_POLICY_SCHEMA = (1, 3)


@dataclass
class GateLine:
    verdict: str  # PASS / FAIL / MISSING
    policy: str
    policy_version: int | None
    config_id: str
    image_ref: str
    image_digest: str | None
    config_sha256: str | None
    profile: str | None
    observed_group: str | None
    reason: str
    handshake_record: str | None = None


@dataclass
class GateResult:
    lines: list[GateLine] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    code: int = EXIT_PASS

    def add(self, line: GateLine) -> None:
        self.lines.append(line)

    def finish(self) -> GateResult:
        verdicts = {x.verdict for x in self.lines}
        if MISSING in verdicts or not self.lines:
            self.code = EXIT_EVIDENCE
        elif FAIL in verdicts:
            self.code = EXIT_FAIL
        else:
            self.code = EXIT_PASS
        return self


def _schema_tuple(version: Any) -> tuple[int, int] | None:
    try:
        major, minor = str(version).split(".")
        return int(major), int(minor)
    except ValueError:
        return None


def load_bundle(path: Path) -> tuple[dict[str, Any] | None, str | None]:
    """The manifest of a bundle, or (None, why it cannot be used)."""
    target = path / "manifest.json" if path.is_dir() else path
    if not target.is_file():
        return None, f"no manifest.json at {path}"
    try:
        doc: dict[str, Any] = json.loads(target.read_text("utf-8"))
    except (OSError, ValueError) as exc:
        return None, f"manifest.json is not readable JSON: {exc}"
    try:
        validate_manifest(doc)
    except jsonschema.ValidationError as exc:
        return None, f"manifest.json does not match its schema: {exc.message[:200]}"
    return doc, None


def _image_digest(manifest: dict[str, Any], ref: str) -> str | None:
    for image in manifest.get("images", []):
        if image.get("ref") == ref:
            digests = image.get("repo_digests") or []
            return str(digests[0] if digests else image.get("id") or "") or None
    return None


def run_gate(
    manifest: dict[str, Any], bundle_dir: Path | None, policy_ids: list[str], known_policies: set[str]
) -> GateResult:
    result = GateResult()
    unknown = [p for p in policy_ids if p not in known_policies]
    if unknown:
        result.notes.append(
            f"unknown policy {', '.join(unknown)}; known policies: {', '.join(sorted(known_policies))}"
        )
        result.code = EXIT_EVIDENCE
        return result
    version = _schema_tuple(manifest.get("schema_version"))
    if version is None or version < FIRST_POLICY_SCHEMA:
        result.notes.append(
            f"the bundle is schema {manifest.get('schema_version')}, which predates policy evaluation "
            "(schema 1.3); there is nothing to judge, so this is missing evidence, not a pass"
        )
        result.code = EXIT_EVIDENCE
        return result
    configs = {c["id"]: c.get("sha256") for c in manifest.get("configs", [])}
    definitions = {d["id"]: d for d in (manifest.get("policies") or {}).get("definitions", [])}
    for pid in policy_ids:
        if pid not in definitions:
            run_with = ", ".join(sorted(definitions)) or "none"
            result.notes.append(
                f"the bundle holds no evaluation of policy {pid} (it was run with: {run_with}); "
                "re-run with --policy to produce one"
            )
            result.add(
                _missing(pid, None, "-", "-", None, None, "no evaluation of this policy in the bundle")
            )
    for r in manifest["results"]:
        by_profile = {p["profile"]: p for p in r["baseline"]["profiles"]}
        digest = _image_digest(manifest, r["image_ref"])
        sha = configs.get(r["config_id"])
        evaluations = {e["policy"]: e for e in (r.get("policy") or {}).get("evaluations", [])}
        for pid in policy_ids:
            if pid not in definitions:
                continue
            ev = evaluations.get(pid)
            if ev is None:
                result.add(
                    _missing(
                        pid,
                        None,
                        r["config_id"],
                        r["image_ref"],
                        digest,
                        sha,
                        "this result has no policy evaluation",
                    )
                )
                continue
            _lines_for(result, ev, r, by_profile, digest, sha, bundle_dir)
    return result.finish()


def _missing(
    pid: str, version: int | None, config: str, image: str, digest: str | None, sha: str | None, why: str
) -> GateLine:
    return GateLine(MISSING, pid, version, config, image, digest, sha, None, None, why)


def _lines_for(
    result: GateResult,
    ev: dict[str, Any],
    r: dict[str, Any],
    by_profile: dict[str, Any],
    digest: str | None,
    sha: str | None,
    bundle_dir: Path | None,
) -> None:
    def line(verdict: str, profile: str | None, group: str | None, reason: str, record: str | None) -> None:
        result.add(
            GateLine(
                verdict, ev["policy"], ev["policy_version"], r["config_id"], r["image_ref"], digest, sha,
                profile, group, reason, record,
            )
        )  # fmt: skip

    observations = ev["observations"]
    if ev["state"] == "NOT_EVALUATED" or not observations:
        # The evaluation's own state wins: a result that was not evaluated is never judged from its
        # observations, even if some are listed.
        code = ev.get("not_evaluated_reason") or "NOT_EVALUATED"
        for o in observations or [None]:
            profile = o["profile"] if o else None
            record = (by_profile.get(profile) or {}).get("handshake_record") if profile else None
            line(
                MISSING, profile, o.get("negotiated_group") if o else None, f"{code}: {ev['reason']}", record
            )
        return
    for o in observations:
        profile = o["profile"]
        record = (by_profile.get(profile) or {}).get("handshake_record")
        if o["result"] == "NOT_EVALUATED" or o.get("offer_verified") is not True:
            line(MISSING, profile, o.get("negotiated_group"), f"OFFER_NOT_VERIFIED: {o['reason']}", record)
        elif bundle_dir is not None and record and not (bundle_dir / record).is_file():
            line(
                MISSING,
                profile,
                o.get("negotiated_group"),
                f"handshake record {record} is not in the bundle",
                record,
            )
        elif o["result"] == "MATCHES":
            line(PASS, profile, o.get("negotiated_group"), o["reason"], record)
        else:
            line(FAIL, profile, o.get("negotiated_group"), o["reason"], record)


def render_text(result: GateResult) -> str:
    out = [f"note: {n}" for n in result.notes]
    for x in result.lines:
        version = f" v{x.policy_version}" if x.policy_version is not None else ""
        profile = x.profile or "-"
        observed = x.observed_group or "-"
        out.append(
            f"{x.verdict:<7} {x.config_id} on {x.image_ref}  profile={profile}  observed={observed}  "
            f"policy={x.policy}{version}: {x.reason}"
        )
    summary = {
        EXIT_PASS: "gate passed",
        EXIT_FAIL: "gate failed: a policy did not match",
        EXIT_EVIDENCE: "gate could not decide: evidence is missing or invalid",
    }
    out.append(f"{summary[result.code]} (exit {result.code})")
    return "\n".join(out)
