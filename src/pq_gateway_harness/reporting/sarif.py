"""SARIF 2.1.0 output for `gate` and `report`.

Mapping (stable rule ids, never renumbered):

| rule      | meaning                                              | level   |
|-----------|------------------------------------------------------|---------|
| PQGH001   | observed handshake does not match the policy         | error   |
| PQGH002   | evidence missing or invalid, the gate cannot decide  | error   |
| PQGH101   | DEFAULT keyword finding, state POSSIBLE              | note    |
| PQGH102   | DEFAULT keyword finding, state OBSERVED              | warning |
| PQGH103   | no explicit ticket key (POSSIBLE)                    | note    |

Passing lines and NOT_EXHIBITED findings produce no result; their counts are in the run's properties.
GitHub code scanning shows a result only if it has a location, reads relative URIs from the repository
root, and needs the path to be the same on every run. So every result gets exactly one physicalLocation
with a repo-relative uri. It is resolved in this order, per config:

1. `--config-root DIR`: the config's file, found under DIR (a path relative to the repository root).
2. the config copy inside the bundle, when the bundle sits inside the repository.
3. `--location-uri FILE`: one file the user names for every result.

If none resolves, `SarifLocationError` is raised: a result with no location would not display, and the gate
must say so instead of writing it. The region is the config line when it is known and the file still has the
hash the run recorded; otherwise `startLine` 1. A line is never guessed.

`partialFingerprints.primaryLocationLineHash` is a hash of (rule, policy, profile, target, config path) and
nothing that changes between runs (no time, run id or bundle path).
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from pq_gateway_harness import __version__
from pq_gateway_harness.reporting.policy_gate import FAIL, PASS, GateResult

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
    {
        "id": "PQGH103",
        "name": "TicketKeysNotPersistent",
        "shortDescription": {"text": "TLS is terminated with no session ticket key in the config"},
        "fullDescription": {
            "text": "Without an explicit ticket key a restart made the pinned nginx and HAProxy images "
            "reject a saved hybrid session (Experiment 8). Returning clients then do a full handshake. "
            "This run did not restart the gateway."
        },
        "defaultConfiguration": {"level": "note"},
    },
]
_RULE_INDEX = {r["id"]: i for i, r in enumerate(RULES)}
_FINDING_RULE = {
    ("DEFAULT_KEYWORD_IN_GROUP_LIST", "POSSIBLE"): ("PQGH101", "note"),
    ("DEFAULT_KEYWORD_IN_GROUP_LIST", "OBSERVED"): ("PQGH102", "warning"),
    ("TICKET_KEYS_NOT_PERSISTENT", "POSSIBLE"): ("PQGH103", "note"),
}


class SarifLocationError(Exception):
    """Some results cannot be given a location, so GitHub would not display them."""

    def __init__(self, config_ids: list[str]) -> None:
        self.config_ids = config_ids
        super().__init__(
            "no repository location for the config(s) "
            + ", ".join(
                "(none: a bundle-level result, only --location-uri can place it)" if c == "-" else c
                for c in sorted(set(config_ids))
            )
            + ": GitHub code scanning does not display a result without one. Pass --config-root DIR "
            "(where the configs live, relative to the repository root), run with the bundle inside the "
            "repository, or name a file with --location-uri."
        )


@dataclass
class Place:
    uri: str  # repo-relative, forward slashes
    stable_path: str  # what the fingerprint hashes; independent of the run
    line_trusted: bool  # the file is the one the run saw


@dataclass
class Resolver:
    manifest: dict[str, Any]
    repo_root: Path
    bundle_dir: Path | None = None
    config_root: str | None = None
    location_uri: str | None = None

    def _repo_relative(self, path: Path) -> str | None:
        try:
            rel = path.resolve().relative_to(self.repo_root.resolve())
        except ValueError:
            return None
        return rel.as_posix()

    def _config(self, config_id: str) -> dict[str, Any] | None:
        return next((c for c in self.manifest.get("configs", []) if c["id"] == config_id), None)

    def resolve(self, config_id: str) -> Place | None:
        cfg = self._config(config_id)
        if cfg is not None and self.config_root:
            root = (self.repo_root / self.config_root).resolve()
            original = Path(cfg["path"])
            candidates = [original] if original.is_absolute() else []
            candidates += [root / original.name]
            same_name = sorted(root.rglob(original.name)) if root.is_dir() else []
            if len(same_name) == 1:  # a bundle made on another machine: find the file by name, if unambiguous
                candidates += same_name
            for cand in candidates:
                cand = cand.resolve()
                if cand.is_file() and cand.is_relative_to(root):
                    uri = self._repo_relative(cand)
                    if uri:
                        same = hashlib.sha256(cand.read_bytes()).hexdigest() == cfg.get("sha256")
                        return Place(uri, uri, same)
        if cfg is not None and self.bundle_dir is not None:
            rel = f"configs/{config_id}{Path(cfg['path']).suffix}"
            copy = self.bundle_dir / rel
            uri = self._repo_relative(copy) if copy.is_file() else None
            if uri:
                return Place(uri, rel, True)  # the bundle path holds the run id, so it is not hashed
        if self.location_uri:
            target = (self.repo_root / self.location_uri).resolve()
            uri = self._repo_relative(target) if target.is_file() else None
            if uri:
                return Place(uri, uri, False)
        return None


def _fingerprint(*parts: object) -> str:
    return hashlib.sha256("\x1f".join(str(p) for p in parts).encode()).hexdigest()[:32]


def _location(place: Place, line: int | None) -> list[dict[str, Any]]:
    start = line if (line and place.line_trusted) else 1
    return [{"physicalLocation": {"artifactLocation": {"uri": place.uri}, "region": {"startLine": start}}}]


def _result(
    rule: str, level: str, text: str, place: Place, line: int | None, props: dict[str, Any]
) -> dict[str, Any]:
    return {
        "ruleId": rule,
        "ruleIndex": _RULE_INDEX[rule],
        "level": level,
        "message": {"text": text},
        "locations": _location(place, line),
        "partialFingerprints": {},  # filled by _number()
        "properties": props,
    }


def _number(results: list[dict[str, Any]], keys: list[str]) -> None:
    """primaryLocationLineHash is `<hash>:<n>`; n counts identical hashes inside one run."""
    seen: dict[str, int] = {}
    for res, key in zip(results, keys, strict=True):
        seen[key] = seen.get(key, 0) + 1
        res["partialFingerprints"] = {"primaryLocationLineHash": f"{key}:{seen[key]}"}


def build_sarif(
    manifest: dict[str, Any],
    bundle_dir: Path | None,
    gate: GateResult | None = None,
    *,
    repo_root: Path | None = None,
    config_root: str | None = None,
    location_uri: str | None = None,
) -> dict[str, Any]:
    """A SARIF log with one run. `gate` None means config findings only (the `report` command).

    Raises SarifLocationError when any result has no repository location.
    """
    resolver = Resolver(manifest, repo_root or Path.cwd(), bundle_dir, config_root, location_uri)
    configs = {c["id"]: c.get("sha256") for c in manifest.get("configs", [])}
    images = {i["ref"]: (i.get("repo_digests") or [i.get("id")])[0] for i in manifest.get("images", [])}
    results: list[dict[str, Any]] = []
    keys: list[str] = []
    unplaced: list[str] = []

    def add(
        rule: str,
        level: str,
        text: str,
        config_id: str,
        profile: str | None,
        target: str,
        line: int | None,
        props: dict[str, Any],
    ) -> None:
        place = resolver.resolve(config_id)
        if place is None:
            unplaced.append(config_id)
            return
        results.append(_result(rule, level, text, place, line, props))
        keys.append(_fingerprint(rule, profile or "-", target, place.stable_path))

    gate_lines = 0
    if gate is not None:
        for x in gate.lines:
            if x.verdict == PASS:
                continue
            rule = "PQGH001" if x.verdict == FAIL else "PQGH002"
            version = f" v{x.policy_version}" if x.policy_version is not None else ""
            props = {
                "policy": x.policy, "policyVersion": x.policy_version, "configId": x.config_id,
                "configSha256": x.config_sha256, "imageRef": x.image_ref, "imageDigest": x.image_digest,
                "profile": x.profile, "observedGroup": x.observed_group, "evidencePath": x.handshake_record,
            }  # fmt: skip
            add(rule, "error", f"{x.policy}{version}: {x.reason}", x.config_id, x.profile,
                f"{x.config_id}@{x.image_ref}#{x.policy}", None, props)  # fmt: skip
            gate_lines += 1
    quiet = 0
    for r in manifest["results"]:
        for f in r.get("config_findings", []):
            if (f["id"], f["state"]) not in _FINDING_RULE:
                quiet += 1
                continue
            rule, level = _FINDING_RULE[(f["id"], f["state"])]
            lines = [c["line"] for c in f["configured"]]
            props = {
                "findingId": f["id"], "cve": f["cve"], "state": f["state"], "confidence": f["confidence"],
                "library": f["library"], "observedWithProfile": f["observed_with_profile"],
                "configId": r["config_id"], "configSha256": configs.get(r["config_id"]),
                "imageRef": r["image_ref"], "imageDigest": images.get(r["image_ref"]),
            }  # fmt: skip
            add(rule, level, f"{f['id']} [{f['state']}, confidence {f['confidence']}]: {f['reason']}",
                r["config_id"], f["observed_with_profile"], f"{r['config_id']}@{r['image_ref']}#{f['id']}",
                lines[0] if lines else None, props)  # fmt: skip
    if unplaced:
        raise SarifLocationError(unplaced)
    _number(results, keys)
    props_run: dict[str, Any] = {
        "bundleSchemaVersion": manifest.get("schema_version"),
        "manifest": "manifest.json",
        "findingsNotExhibited": quiet,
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
        "results": results,
        "properties": props_run,
    }
    if gate is not None:
        props_run["gatePassed"] = sum(1 for x in gate.lines if x.verdict == PASS)
        props_run["gateNotes"] = list(gate.notes)
        run["invocations"] = [{"executionSuccessful": gate.code != 2, "exitCode": gate.code}]
    return {"$schema": SARIF_SCHEMA_URL, "version": SARIF_VERSION, "runs": [run]}
