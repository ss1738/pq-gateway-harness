"""Run orchestration: images -> capability probes -> baseline runs -> mutations -> bundle."""

from __future__ import annotations

import json
import platform
import shutil
import sys
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from pq_gateway_harness import __version__
from pq_gateway_harness.clients.profiles import DEFAULT_PROFILES, get_profile, load_profiles
from pq_gateway_harness.clients.spec import ProfileError
from pq_gateway_harness.config.discovery import discover
from pq_gateway_harness.config.model import ConfigEntry, OriginTarget
from pq_gateway_harness.diagnostics import FailureContext, diagnose_failure
from pq_gateway_harness.diagnostics.probe import ImageProbe
from pq_gateway_harness.docker.client_image import client_openssl_version
from pq_gateway_harness.docker.images import ImageInfo, inspect_image
from pq_gateway_harness.docker.runner import Docker
from pq_gateway_harness.docker.session import ConfigRun, Harness, slug
from pq_gateway_harness.findings import default_keyword_finding, ticket_keys_finding
from pq_gateway_harness.gateways.registry import gateway_of_image, get_gateway, infer_gateway
from pq_gateway_harness.knowledge import load_knowledge
from pq_gateway_harness.mutations.catalog import get_mutations
from pq_gateway_harness.policies.evaluate import evaluate_result
from pq_gateway_harness.policies.obsolete import find_obsolete_in_config
from pq_gateway_harness.policies.spec import Policy, PolicyError, load_policies
from pq_gateway_harness.provenance import build_environment
from pq_gateway_harness.reporting.coverage import classify_cell, compute_coverage
from pq_gateway_harness.reporting.policies import compute_policy_report
from pq_gateway_harness.reporting.summary import write_summary
from pq_gateway_harness.results.schema import validate_coverage, validate_manifest, validate_policies
from pq_gateway_harness.results.verdicts import baseline_verdicts, mutation_verdict
from pq_gateway_harness.tls.evidence import handshake_record
from pq_gateway_harness.utils.hashing import sha256_file
from pq_gateway_harness.utils.log import RunLog


class RunError(Exception):
    """A problem with the environment or arguments, not with a config under test."""


@dataclass
class RunOptions:
    inputs: list[Path]
    images: list[str]
    output_dir: Path
    client_image: str
    manifest: Path | None = None
    profiles: list[str] = field(default_factory=lambda: list(DEFAULT_PROFILES))
    policies: list[str] = field(default_factory=list)
    policy_dirs: list[Path] = field(default_factory=list)
    mutations: list[str] = field(default_factory=list)
    timeout: int = 60
    pull: bool = False
    verbose: bool = False
    profile_dirs: list[Path] = field(default_factory=list)
    check_ticket_keys: bool = False  # opt-in: a resumption-performance note, not a PQ result
    origin_config: Path | None = None
    origin_image: str | None = None
    command_line: list[str] = field(default_factory=list)


def _short_ref(ref: str) -> str:
    """File-name-friendly image label: a pinned digest is shortened to 12 hex characters."""
    name, sep, digest = ref.partition("@sha256:")
    return f"{slug(name)}-{digest[:12]}" if sep else slug(ref)


def now_utc() -> datetime:
    return datetime.now(UTC).replace(microsecond=0)


def capability_probe(
    harness: Harness, info: ImageInfo, run_dir: Path, certs_note: str = ""
) -> dict[str, Any]:
    """Can this image's gateway + TLS library negotiate X25519MLKEM768 at all?

    Answered by starting a minimal config that asks for the hybrid group and handshaking with
    a client that offers only that group. It is measured, not inferred from version numbers.
    """
    gateway = get_gateway(info.gateway)
    port = 8443
    entry = ConfigEntry(
        id=f"capability-{info.gateway}",
        content_id="capability",
        path=Path("probe" + gateway.config_suffixes[0]),
        gateway=info.gateway,
        sha256="0" * 64,
        text="",
    )
    text = gateway.capability_probe_config(port)
    run = harness.run_config(
        f"capability.{slug(info.ref)}",
        gateway,
        info.ref,
        entry,
        text,
        [get_profile("pq-only")],
        port=port,
    )
    if run.start.started:
        outcome = run.profiles[0]
        if outcome.hybrid_used:
            return {
                "capable": True,
                "evidence": f"pq-only client negotiated {outcome.negotiated_group}",
                "log": run.profile_logs.get("pq-only"),
            }
        seen = (
            f"failed (alert {outcome.alert})"
            if not outcome.handshake_ok
            else f"negotiated {outcome.negotiated_group}"
        )
        return {
            "capable": False,
            "evidence": f"a config that requests X25519MLKEM768 started, but the pq-only client {seen}",
            "log": run.profile_logs.get("pq-only"),
        }
    failure = run.start.failure
    if failure and failure.category == "tls_library_limitation":
        return {
            "capable": False,
            "evidence": f"the image rejects the hybrid group: {failure.summary}",
            "log": run.start.check_log,
        }
    return {
        "capable": None,
        "evidence": f"capability could not be determined: {failure.category if failure else 'unknown'}: "
        f"{failure.summary if failure else ''}",
        "log": run.start.check_log,
    }


def execute_run(opts: RunOptions) -> Path:
    log_path = None
    docker = Docker()
    try:
        docker.require()
    except Exception as exc:
        raise RunError(str(exc)) from exc

    entries = discover(opts.inputs, opts.manifest)
    if not entries:
        raise RunError("no gateway configs found in the given paths (see 'pq-gateway-harness validate')")
    if opts.origin_config is not None:
        entries = _attach_cli_origin(entries, opts.origin_config, opts.origin_image)
    try:
        registry = load_profiles(opts.profile_dirs)
    except ProfileError as exc:
        raise RunError(str(exc)) from exc
    try:
        policy_registry = load_policies(opts.policy_dirs)
    except PolicyError as exc:
        raise RunError(str(exc)) from exc
    unknown_policies = [p for p in opts.policies if p not in policy_registry]
    if unknown_policies:
        raise RunError(
            f"unknown policy(ies): {', '.join(unknown_policies)}; known: {', '.join(policy_registry)}"
        )
    selected_policies = [policy_registry[p] for p in dict.fromkeys(opts.policies)]
    # A policy judges a named client profile; run it too if the matrix lacks it, and say so.
    profile_names = list(opts.profiles)
    profiles_added = [
        name
        for name in dict.fromkeys(n for pol in selected_policies for n in pol.profiles)
        if name not in profile_names
    ]
    profile_names += profiles_added
    unknown = [p for p in profile_names if p not in registry]
    if unknown:
        raise RunError(f"unknown client profile(s): {', '.join(unknown)}; known: {', '.join(registry)}")
    profiles = [get_profile(p, registry) for p in profile_names]
    mutations = get_mutations(opts.mutations)

    images_by_gateway: dict[str, list[str]] = {}
    for ref in opts.images:
        gateway, image = gateway_of_image(ref)
        images_by_gateway.setdefault(gateway, []).append(image)
    for entry in entries:
        if entry.origin is not None and entry.origin.image:
            gateway, image = gateway_of_image(
                entry.origin.image
                if "=" in entry.origin.image or entry.origin.gateway in entry.origin.image
                else f"{entry.origin.gateway}={entry.origin.image}"
            )
            images_by_gateway.setdefault(gateway, [])
            if image not in images_by_gateway[gateway]:
                images_by_gateway[gateway].append(image)
    needed = {e.gateway for e in entries}
    needed |= {e.origin.gateway for e in entries if e.origin is not None}
    missing = sorted(needed - set(images_by_gateway))
    if missing:
        raise RunError(f"no image given for: {', '.join(missing)}. Pass --image nginx:1.29 / haproxy:3.2")

    if not docker.image_exists(opts.client_image):
        raise RunError(
            f"the TLS client image {opts.client_image!r} does not exist. Run 'pq-gateway-harness init' "
            "once (needs network to build it)."
        )

    started = now_utc()
    run_id = started.strftime("%Y%m%dT%H%M%SZ")
    run_dir = (opts.output_dir / run_id).resolve()
    suffix = 1
    while run_dir.exists():
        suffix += 1
        run_dir = (opts.output_dir / f"{run_id}-{suffix}").resolve()
        run_id = run_dir.name
    for sub in ("configs", "images", "mutations", "clients", "handshakes", "diagnostics", "logs", "verdicts"):
        (run_dir / sub).mkdir(parents=True)
    log_path = run_dir / "logs" / "harness.jsonl"
    docker.log = RunLog(log_path, opts.verbose)

    image_infos: dict[str, ImageInfo] = {}
    for gateway_name, refs in images_by_gateway.items():
        for ref in refs:
            if not docker.image_exists(ref):
                if not opts.pull:
                    raise RunError(
                        f"image {ref!r} is not present locally. Pull it first (docker pull {ref}) or pass "
                        "--pull. The harness never pulls images implicitly."
                    )
                docker.run(["pull", ref], timeout=900)
            info = inspect_image(docker, gateway_name, ref, get_gateway(gateway_name))
            if not info.present:
                raise RunError(f"image {ref!r} could not be inspected")
            image_infos[ref] = info

    harness = Harness(docker, opts.client_image, run_dir, opts.timeout, run_dir / "work" / "certs")
    harness.make_certs()

    capabilities: dict[str, dict[str, Any]] = {}
    for ref, info in image_infos.items():
        capabilities[ref] = capability_probe(harness, info, run_dir)

    diagnoser = Diagnoser(harness)
    results: list[dict[str, Any]] = []
    for entry in entries:
        shutil.copyfile(entry.path, run_dir / "configs" / f"{entry.id}{entry.path.suffix}")
        if entry.origin is not None:
            shutil.copyfile(
                entry.origin.path,
                run_dir / "configs" / f"{entry.id}.origin{entry.origin.path.suffix}",
            )
        for ref in images_by_gateway[entry.gateway]:
            origin_image = None
            if entry.origin is not None:
                origin_image = _origin_image(entry.origin, images_by_gateway, image_infos)
            results.append(
                _run_pair(
                    harness,
                    entry,
                    ref,
                    capabilities[ref],
                    profiles,
                    mutations,
                    run_dir,
                    diagnoser,
                    image_infos[ref],
                    selected_policies,
                    opts.check_ticket_keys,
                    origin_image,
                )
            )

    finished = now_utc()
    manifest = build_manifest(
        opts,
        run_id,
        started,
        finished,
        docker,
        harness,
        entries,
        image_infos,
        capabilities,
        results,
    )
    environment = build_environment(
        run_id=run_id,
        started_utc=started.isoformat(),
        docker=docker,
        image_infos=image_infos,
        capabilities=capabilities,
        client_image=manifest["client_image"],
        profiles=profiles,
        mutations=mutations,
    )
    (run_dir / "environment.json").write_text(json.dumps(environment, indent=2) + "\n", "utf-8")
    manifest["environment"] = environment
    coverage = compute_coverage(manifest)
    validate_coverage(coverage)
    (run_dir / "coverage.json").write_text(json.dumps(coverage, indent=2) + "\n", "utf-8")
    manifest["coverage"] = {"file": "coverage.json", "label": coverage["label"], "totals": coverage["totals"]}
    if selected_policies:
        manifest["policies"] = {
            "file": "policies.json",
            "definitions": [p.to_dict() for p in selected_policies],
        }
        if profiles_added:
            manifest["policies"]["profiles_added"] = profiles_added
        policy_report = compute_policy_report(manifest)
        validate_policies(policy_report)
        (run_dir / "policies.json").write_text(json.dumps(policy_report, indent=2) + "\n", "utf-8")
        manifest["policies"].update(label=policy_report["label"], totals=policy_report["totals"])
    validate_manifest(manifest)
    (run_dir / "manifest.json").write_text(json.dumps(manifest, indent=2, sort_keys=False) + "\n", "utf-8")
    write_summary(manifest, run_dir / "summary.md")
    shutil.rmtree(run_dir / "work", ignore_errors=True)
    return run_dir


def _profile_dicts(run: ConfigRun, run_dir: Path) -> list[dict[str, Any]]:
    """One record per handshake; the full evidence is also written to handshakes/<key>.<profile>.json."""
    out = []
    for p in run.profiles:
        d = p.to_dict()
        d["client_log"] = run.profile_logs.get(p.profile)
        d["command"] = run.profile_commands.get(p.profile)
        d["exit_code"] = run.profile_exit_codes.get(p.profile)
        definition = run.profile_defs.get(p.profile)
        if definition is not None:
            record = handshake_record(
                definition,
                p,
                client_log=d["client_log"],
                gateway_log=run.start.gateway_log,
                exit_code=d["exit_code"],
            )
            path = run_dir / "handshakes" / f"{run.key}.{p.profile}.json"
            path.write_text(json.dumps(record, indent=2) + "\n", "utf-8")
            d["client_profile"] = record["client_profile"]
            d["offer_verified"] = record["offer_verified"]
            d["offer_problems"] = record["offer_problems"]
            d["explanation"] = record["explanation"]
            d["supports"] = record["supports"]
            d["handshake_record"] = str(path.relative_to(run_dir))
        out.append(d)
    return out


class Diagnoser:
    """Builds and stores a diagnosis for every config run that did not start."""

    def __init__(self, harness: Harness) -> None:
        self.harness = harness
        self.probe = ImageProbe(harness.docker)
        self.knowledge = load_knowledge()

    def diagnose(
        self,
        run: ConfigRun,
        entry: ConfigEntry,
        info: ImageInfo,
        gateway: Any,
        text: str,
        config_path: str | None,
        capability: dict[str, Any] | None,
    ) -> dict[str, Any] | None:
        start = run.start
        if start.started or start.failure is None:
            return None
        run_dir = self.harness.run_dir
        log_rel = start.check_log if start.phase == "check" else start.gateway_log
        log_text = (run_dir / log_rel).read_text("utf-8", errors="replace") if log_rel else ""
        digest = (info.repo_digests or [info.id or ""])[0] or None
        ctx = FailureContext(
            key=run.key,
            gateway=gateway.name,
            gateway_config_path=gateway.config_path,
            image_ref=info.ref,
            image_digest=digest,
            gateway_version=info.gateway_version,
            tls_library=dict(info.tls_library),
            official_status=self.knowledge.official_status(
                gateway.name, info.ref, list(info.repo_digests or []), info.id
            ),
            config_id=entry.id,
            config_sha256=entry.sha256,
            config_text=text,
            config_bundle_path=config_path,
            phase=start.phase,
            legacy_category=start.failure.category,
            legacy_summary=start.failure.summary,
            log_path=log_rel,
            log_text=log_text,
            capability=capability,
            knowledge=self.knowledge,
            probe=self.probe,
            mount_targets=self.harness.supplied_paths(gateway, entry),
            capability_log=(capability or {}).get("log"),
        )
        diagnostic = diagnose_failure(ctx).to_dict()
        path = run_dir / "diagnostics" / f"{run.key}.json"
        path.write_text(json.dumps(diagnostic, indent=2) + "\n", "utf-8")
        diagnostic["path"] = str(path.relative_to(run_dir))
        return diagnostic


def _run_pair(
    harness: Harness,
    entry: ConfigEntry,
    ref: str,
    capability: dict[str, Any],
    profiles: list[Any],
    mutations: list[Any],
    run_dir: Path,
    diagnoser: Diagnoser,
    info: ImageInfo,
    policies: list[Policy] | None = None,
    check_ticket_keys: bool = False,
    origin_image: str | None = None,
) -> dict[str, Any]:
    gateway = get_gateway(entry.gateway)
    key = f"{entry.id}.{_short_ref(ref)}"
    base = _run_one(harness, f"{key}.baseline", gateway, ref, entry, entry.text, profiles, origin_image)
    base_diagnosis = diagnoser.diagnose(
        base, entry, info, gateway, entry.text, f"configs/{entry.id}{entry.path.suffix}", capability
    )
    verdicts, details = baseline_verdicts(base, capability, base_diagnosis)
    base_start = base.start.to_dict()
    base_start["diagnosis"] = base_diagnosis
    record: dict[str, Any] = {
        "key": key,
        "config_id": entry.id,
        "image_ref": ref,
        "baseline": {
            "start": base_start,
            "profiles": _profile_dicts(base, run_dir),
            "verdicts": verdicts,
            "verdict_details": details,
            **({"origin_leg": dict(base.origin_leg)} if base.origin_leg else {}),
        },
        "mutations": [],
    }
    candidates = [
        default_keyword_finding(gateway, entry.text, info.tls_library, record["baseline"]["profiles"]),
        ticket_keys_finding(gateway, entry.text, info.tls_library) if check_ticket_keys else None,
    ]
    found = [
        c for c in candidates if c
    ]  # each is absent unless the config (and, for the first, the image) match
    if found:
        record["config_findings"] = found
    if policies:  # observed baseline handshakes only; never the mutated runs
        record["policy"] = evaluate_result(policies, record, find_obsolete_in_config(gateway, entry.text))
    for mutation in mutations:
        outcome = mutation.apply(gateway, entry.text)
        mutated: ConfigRun | None = None
        diff_path: str | None = None
        mutated_path: str | None = None
        if outcome.applied and outcome.text is not None:
            diff_file = run_dir / "mutations" / f"{key}.{mutation.id}.diff"
            diff_file.write_text(outcome.diff, "utf-8")
            diff_path = str(diff_file.relative_to(run_dir))
            conf_file = run_dir / "mutations" / f"{key}.{mutation.id}{entry.path.suffix}"
            conf_file.write_text(outcome.text, "utf-8")
            mutated_path = str(conf_file.relative_to(run_dir))
            if base.start.started:
                mutated = _run_one(
                    harness, f"{key}.{mutation.id}", gateway, ref, entry, outcome.text, profiles, origin_image
                )
        shadowed = (
            mutation.shadow_reason(gateway, entry.text, outcome.text)
            if outcome.applied and outcome.text is not None
            else None
        )
        verdict = mutation_verdict(mutation, base, mutated, outcome.applied, outcome.note, shadowed)
        mutated_start = mutated.start.to_dict() if mutated else None
        if mutated and mutated_start is not None and outcome.text is not None:
            mutated_start["diagnosis"] = diagnoser.diagnose(
                mutated, entry, info, gateway, outcome.text, mutated_path, capability
            )
        verdict.update(
            note=outcome.note,
            diff_path=diff_path,
            config_path=mutated_path,
            start=mutated_start,
            profiles=_profile_dicts(mutated, run_dir) if mutated else [],
            **({"origin_leg": dict(mutated.origin_leg)} if mutated and mutated.origin_leg else {}),
        )
        # The verdict says what was observed; coverage_state says whether it counts toward the metric.
        state, reason, _ = classify_cell(record, verdict)
        verdict.update(coverage_state=state, coverage_reason=reason)
        record["mutations"].append(verdict)
    (run_dir / "verdicts" / f"{key}.json").write_text(json.dumps(record, indent=2) + "\n", "utf-8")
    return record


def build_manifest(
    opts: RunOptions,
    run_id: str,
    started: datetime,
    finished: datetime,
    docker: Docker,
    harness: Harness,
    entries: list[ConfigEntry],
    image_infos: dict[str, ImageInfo],
    capabilities: dict[str, dict[str, Any]],
    results: list[dict[str, Any]],
) -> dict[str, Any]:
    versions = docker.versions()
    client = docker.run(["inspect", "--type", "image", opts.client_image])
    client_meta = json.loads(client.stdout)[0] if client.returncode == 0 else {}
    images = []
    for ref, info in image_infos.items():
        d = info.to_dict()
        d["pq_capability"] = capabilities[ref]
        images.append(d)
        (harness.run_dir / "images" / f"{slug(ref)}.json").write_text(json.dumps(d, indent=2) + "\n", "utf-8")

    hr = {"detected": 0, "not_detected": 0, "invalid": 0, "baseline_not_startable": 0}
    for r in results:
        for m in r["mutations"]:
            if m["mutation"] != "hybrid-removal":
                continue
            key = {
                "MUTATION_DETECTED": "detected",
                "MUTATION_NOT_DETECTED": "not_detected",
                "BASELINE_NOT_STARTABLE": "baseline_not_startable",
            }.get(m["verdict"], "invalid")
            hr[key] += 1
    summary = {
        "configs_run": len(results),
        "configs_started": sum(1 for r in results if r["baseline"]["start"]["started"]),
        "baseline_hybrid": sum(1 for r in results if "PQ_HYBRID_NEGOTIATED" in r["baseline"]["verdicts"]),
        "hybrid_removal": hr,
    }
    return {
        "schema_version": "1.6",
        "tool": {"name": "pq-gateway-harness", "version": __version__},
        "run": {
            "id": run_id,
            "started_utc": started.isoformat(),
            "finished_utc": finished.isoformat(),
            "command_line": opts.command_line or sys.argv,
            "offline": True,
            "redacted": False,
        },
        "host": {
            "os": platform.platform(),
            "arch": platform.machine(),
            "python": platform.python_version(),
        },
        "docker": {
            "client_version": versions.get("client"),
            "server_version": versions.get("server"),
        },
        "client_image": {
            "ref": opts.client_image,
            "id": client_meta.get("Id"),
            "repo_digests": client_meta.get("RepoDigests") or [],
            "openssl_version": client_openssl_version(docker, opts.client_image),
        },
        "images": images,
        "configs": [
            {
                "id": e.id,
                "content_id": e.content_id,
                "path": str(e.path),
                "sha256": e.sha256,
                "gateway": e.gateway,
                "label": e.label,
                "source": e.source,
                "license": e.license,
                "notes": e.notes,
                "port": e.port,
                **(
                    {
                        "origin": {
                            "path": str(e.origin.path),
                            "sha256": e.origin.sha256,
                            "gateway": e.origin.gateway,
                            "port": e.origin.port,
                            "image": e.origin.image,
                        }
                    }
                    if e.origin is not None
                    else {}
                ),
            }
            for e in entries
        ],
        "results": results,
        "summary": summary,
        "commands": [
            {"argv": c.argv, "exit_code": c.exit_code, "duration_s": c.duration_s} for c in docker.commands
        ],
    }


def _attach_cli_origin(entries: list[ConfigEntry], path: Path, image: str | None) -> list[ConfigEntry]:
    if not path.is_file():
        raise RunError(f"--origin-config {path}: no such file")
    text = path.read_text("utf-8", "replace")
    gateway = infer_gateway(path, text)
    if gateway is None:
        raise RunError(f"--origin-config {path}: cannot tell whether this is nginx or HAProxy")
    origin = OriginTarget(
        path=path.resolve(),
        gateway=gateway,
        sha256=sha256_file(path),
        text=text,
        image=image,
    )
    attached: list[ConfigEntry] = []
    for entry in entries:
        attached.append(entry if entry.origin is not None else replace(entry, origin=origin))
    return attached


def _origin_image(
    origin: OriginTarget, images_by_gateway: dict[str, list[str]], image_infos: dict[str, ImageInfo]
) -> str:
    if origin.image:
        _, image = gateway_of_image(
            origin.image
            if "=" in origin.image or origin.gateway in origin.image
            else f"{origin.gateway}={origin.image}"
        )
        if image not in image_infos and origin.image not in image_infos:
            raise RunError(f"origin image {origin.image!r} was not inspected")
        return image if image in image_infos else origin.image
    refs = images_by_gateway.get(origin.gateway) or []
    if not refs:
        raise RunError(f"no image given for origin gateway {origin.gateway}")
    return refs[0]


def _run_one(
    harness: Harness,
    key: str,
    gateway: Any,
    ref: str,
    entry: ConfigEntry,
    text: str,
    profiles: list[Any],
    origin_image: str | None,
) -> ConfigRun:
    if entry.origin is None:
        return harness.run_config(key, gateway, ref, entry, text, profiles)
    if not origin_image:
        raise RunError(f"{entry.id}: origin is configured but no origin image was resolved")
    return harness.run_with_origin(
        key, gateway, ref, entry, text, entry.origin, origin_image, profiles, edge_port=entry.port
    )
