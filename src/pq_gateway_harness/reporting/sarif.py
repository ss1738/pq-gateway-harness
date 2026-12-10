"""SARIF 2.1.0 output for `gate` and `report`.

Mapping (stable rule ids, never renumbered):

| rule      | meaning                                              | level   |
|-----------|------------------------------------------------------|---------|
| PQGH001   | observed handshake does not match the policy         | error   |
| PQGH002   | evidence missing or invalid, the gate cannot decide  | error   |
| PQGH101   | DEFAULT keyword finding, state POSSIBLE              | note    |
| PQGH102   | DEFAULT keyword finding, state OBSERVED              | warning |

Passing lines and NOT_EXHIBITED findings produce no result; their counts are in the run's properties.
A result gets a location only when the bundle holds the config copy it is about, and a region only when
the config line is known (the DEFAULT finding records it). Policy results are about a handshake, not a
config line, so they carry the config file but no region.
"""

from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Any

from pq_gateway_harness import __version__
from pq_gateway_harness.reporting.policy_gate import FAIL, PASS, GateLine, GateResult

SARIF_VERSION = "2.1.0"
SARIF_SCHEMA_URL = (
    "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json"
)

RULES: list[dict[str, Any]] = [
    {
        "id": "PQGH001",
        "name": "PolicyMismatch",
        "shortDescription": {
            "text": "An observed handshake does not match the policy's key-exchange parameters"
        },
        "fullDescription": {
            "text": "The client profile the policy names completed a verified handshake whose negotiated "
            "group is not one the policy accepts. This describes an observed key exchange only."
        },
        "defaultConfiguration": {"level": "error"},
    },
    {
        "id": "PQGH002",
        "name": "EvidenceMissing",
        "shortDescription": {"text": "The gate could not decide because evidence is missing or invalid"},
        "fullDescription": {
            "text": "No policy verdict could be formed: the ClientHello was not verified, the baseline did "
            "not start, the profile was not run, the policy was not evaluated, or a record is absent. "
            "Missing evidence is never reported as a pass."
        },
        "defaultConfiguration": {"level": "error"},
    },
    {
        "id": "PQGH101",
        "name": "DefaultKeywordPossible",
        "shortDescription": {
            "text": "DEFAULT in a group list on an OpenSSL version range with CVE-2026-2673"
        },
        "fullDescription": {
            "text": "The config uses the DEFAULT keyword in a group list and the image reports an OpenSSL "
            "version in the range the advisory lists. A version number alone does not show exposure "
            "(distributions backport fixes); no deferring-client handshake confirmed it."
        },
        "defaultConfiguration": {"level": "note"},
    },
    {
        "id": "PQGH102",
        "name": "DefaultKeywordObserved",
        "shortDescription": {
            "text": "A handshake showed the CVE-2026-2673 behaviour with DEFAULT in the group list"
        },
        "fullDescription": {
            "text": "A verified client that supports a hybrid group but sent only classical key shares "
            "completed the handshake with a classical group and no HelloRetryRequest."
        },
        "defaultConfiguration": {"level": "warning"},
    },
]
_RULE_INDEX = {r["id"]: i for i, r in enumerate(RULES)}
_FINDING_RULE = {"POSSIBLE": ("PQGH101", "note"), "OBSERVED": ("PQGH102", "warning")}


def _fingerprint(*parts: object) -> str:
    return hashlib.sha256("|".join(str(p) for p in parts).encode()).hexdigest()


def _config_uri(manifest: dict[str, Any], config_id: str, bundle_dir: Path | None) -> str | None:
    """Bundle-relative path of the config copy, only if that file is really in the bundle."""
    if bundle_dir is None:
        return None
    for c in manifest.get("configs", []):
        if c["id"] == config_id:
            rel = f"configs/{config_id}{Path(c['path']).suffix}"
            return rel if (bundle_dir / rel).is_file() else None
    return None


def _location(uri: str | None, line: int | None = None) -> list[dict[str, Any]]:
    if uri is None:
        return []
    physical: dict[str, Any] = {"artifactLocation": {"uri": uri}}
    if line is not None:
        physical["region"] = {"startLine": line}
    return [{"physicalLocation": physical}]


def _result(
    rule: str, level: str, text: str, locations: list[dict[str, Any]], props: dict[str, Any], fp: str
) -> dict[str, Any]:
    out: dict[str, Any] = {
        "ruleId": rule,
        "ruleIndex": _RULE_INDEX[rule],
        "level": level,
        "message": {"text": text},
        "partialFingerprints": {"pqghResult/v1": fp},
        "properties": props,
    }
    if locations:
        out["locations"] = locations
    return out


def _gate_result(line: GateLine, manifest: dict[str, Any], bundle_dir: Path | None) -> dict[str, Any] | None:
    if line.verdict == PASS:
        return None
    rule = "PQGH001" if line.verdict == FAIL else "PQGH002"
    version = f" v{line.policy_version}" if line.policy_version is not None else ""
    text = f"{line.policy}{version}: {line.reason}"
    props = {
        "policy": line.policy,
        "policyVersion": line.policy_version,
        "configId": line.config_id,
        "configSha256": line.config_sha256,
        "imageRef": line.image_ref,
        "imageDigest": line.image_digest,
        "profile": line.profile,
        "observedGroup": line.observed_group,
        "evidencePath": line.handshake_record,
    }
    fp = _fingerprint(
        rule, line.policy, line.config_sha256, line.image_digest or line.image_ref, line.profile
    )
    return _result(
        rule, "error", text, _location(_config_uri(manifest, line.config_id, bundle_dir)), props, fp
    )


def _finding_results(manifest: dict[str, Any], bundle_dir: Path | None) -> tuple[list[dict[str, Any]], int]:
    results: list[dict[str, Any]] = []
    quiet = 0
    configs = {c["id"]: c.get("sha256") for c in manifest.get("configs", [])}
    images = {i["ref"]: (i.get("repo_digests") or [i.get("id")])[0] for i in manifest.get("images", [])}
    for r in manifest["results"]:
        for f in r.get("config_findings", []):
            if f["state"] not in _FINDING_RULE:
                quiet += 1
                continue
            rule, level = _FINDING_RULE[f["state"]]
            uri = _config_uri(manifest, r["config_id"], bundle_dir)
            lines = [c["line"] for c in f["configured"]]
            locations = _location(uri, lines[0]) if lines else _location(uri)
            props = {
                "findingId": f["id"],
                "cve": f["cve"],
                "state": f["state"],
                "confidence": f["confidence"],
                "library": f["library"],
                "observedWithProfile": f["observed_with_profile"],
                "configId": r["config_id"],
                "configSha256": configs.get(r["config_id"]),
                "imageRef": r["image_ref"],
                "imageDigest": images.get(r["image_ref"]),
            }
            fp = _fingerprint(rule, configs.get(r["config_id"]), images.get(r["image_ref"]) or r["image_ref"])
            results.append(
                _result(
                    rule,
                    level,
                    f"{f['id']} [{f['state']}, confidence {f['confidence']}]: {f['reason']}",
                    locations,
                    props,
                    fp,
                )
            )
    return results, quiet


def build_sarif(
    manifest: dict[str, Any], bundle_dir: Path | None, gate: GateResult | None = None
) -> dict[str, Any]:
    """A SARIF log with one run. `gate` None means config findings only (the `report` command)."""
    results: list[dict[str, Any]] = []
    props: dict[str, Any] = {
        "bundleSchemaVersion": manifest.get("schema_version"),
        "manifest": "manifest.json",
    }
    run: dict[str, Any] = {
        "tool": {
            "driver": {
                "name": "pq-gateway-harness",
                "version": __version__,
                "semanticVersion": __version__,
                "rules": RULES,
            }
        },
    }
    if gate is not None:
        results += [r for r in (_gate_result(x, manifest, bundle_dir) for x in gate.lines) if r]
        props["gatePassed"] = sum(1 for x in gate.lines if x.verdict == PASS)
        props["gateNotes"] = list(gate.notes)
        run["invocations"] = [{"executionSuccessful": gate.code != 2, "exitCode": gate.code}]
    findings, quiet = _finding_results(manifest, bundle_dir)
    results += findings
    props["findingsNotExhibited"] = quiet
    run["results"] = results
    run["properties"] = props
    return {"$schema": SARIF_SCHEMA_URL, "version": SARIF_VERSION, "runs": [run]}
