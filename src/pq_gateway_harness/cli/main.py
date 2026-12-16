"""Command-line interface."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

import jsonschema

from pq_gateway_harness import __version__
from pq_gateway_harness.clients.profiles import DEFAULT_PROFILES, load_profiles
from pq_gateway_harness.clients.spec import ProfileError
from pq_gateway_harness.config.discovery import DiscoveryError, discover
from pq_gateway_harness.config.project import DEFAULT_TEMPLATE, PROJECT_FILE, Settings
from pq_gateway_harness.docker.client_image import build_client_image
from pq_gateway_harness.docker.runner import Docker, DockerUnavailable
from pq_gateway_harness.gateways.base import is_pq_group, template_marker
from pq_gateway_harness.gateways.registry import get_gateway
from pq_gateway_harness.mutations.catalog import ALIASES, MUTATIONS
from pq_gateway_harness.orchestrate import RunError, RunOptions, execute_run
from pq_gateway_harness.policies.spec import PolicyError, load_policies
from pq_gateway_harness.reporting.diff import diff_runs, render_diff
from pq_gateway_harness.reporting.gate import GateError, check_gates_can_fire, policy_hits, split_fail_on
from pq_gateway_harness.reporting.policy_gate import EXIT_EVIDENCE, load_bundle, render_text, run_gate
from pq_gateway_harness.reporting.redact import redact_bundle
from pq_gateway_harness.reporting.regress import compare
from pq_gateway_harness.reporting.regress import render as render_regressions
from pq_gateway_harness.reporting.sarif import SarifLocationError, build_sarif
from pq_gateway_harness.reporting.summary import render_markdown, render_terminal
from pq_gateway_harness.results.schema import validate_manifest


def _load_manifest(path: Path) -> dict[str, Any]:
    target = path / "manifest.json" if path.is_dir() else path
    if not target.is_file():
        raise SystemExit(f"error: no manifest.json at {path}")
    doc: dict[str, Any] = json.loads(target.read_text("utf-8"))
    return doc


def cmd_init(args: argparse.Namespace) -> int:
    settings = Settings.load()
    docker = Docker()
    try:
        docker.require()
    except DockerUnavailable as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if not Path(PROJECT_FILE).exists():
        Path(PROJECT_FILE).write_text(DEFAULT_TEMPLATE, encoding="utf-8")
        print(f"wrote {PROJECT_FILE}")
    if docker.image_exists(settings.client_image) and not args.rebuild:
        print(f"TLS client image {settings.client_image} already exists")
    else:
        print(f"building TLS client image {settings.client_image} (needs network once)...")
        ok, output = build_client_image(docker, settings.client_image)
        if not ok:
            print(output, file=sys.stderr)
            print("error: could not build the client image", file=sys.stderr)
            return 2
    for refs in (settings.images or {"nginx": ["nginx:1.29"], "haproxy": ["haproxy:3.2"]}).values():
        for ref in refs:
            if docker.image_exists(ref):
                print(f"image {ref}: present")
            elif args.pull:
                print(f"pulling {ref}...")
                docker.run(["pull", ref], timeout=900)
            else:
                print(f"image {ref}: not present (run 'docker pull {ref}' or 'init --pull')")
    return 0


def cmd_validate(args: argparse.Namespace) -> int:
    try:
        entries = discover([Path(p) for p in args.paths], Path(args.manifest) if args.manifest else None)
    except DiscoveryError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if not entries:
        print("no complete nginx or HAProxy configs found", file=sys.stderr)
        return 2
    problems = 0
    for e in entries:
        gw = get_gateway(e.gateway)
        issues: list[str] = []
        marker = template_marker(e.text)
        if marker:
            issues.append(f"unrendered template: {marker}")
        ports = [e.port] if e.port else gw.tls_ports(e.text)
        if not ports:
            issues.append("no TLS listener found (set 'port' in the manifest)")
        elif len(set(ports)) > 1:
            issues.append(f"several TLS ports {sorted(set(ports))}: set 'port' in the manifest")
        refs = gw.referenced_groups(e.text)
        pq = [g for g in refs if is_pq_group(g)]
        print(
            f"{e.id}  [{e.gateway}]  sha256={e.sha256[:12]}  tls_port={ports[0] if ports else '-'}  "
            f"explicit_groups={':'.join(refs) or 'none (gateway defaults)'}  "
            f"pq_named={'yes' if pq else 'no'}"
            + (f"  origin={e.origin.gateway}:{e.origin.path.name}" if e.origin is not None else "")
        )
        for issue in issues:
            problems += 1
            print(f"    problem: {issue}")
    print(
        f"\n{len(entries)} config(s), {problems} problem(s). 'validate' reads files only; it starts nothing."
    )
    return 1 if problems else 0


def cmd_run(args: argparse.Namespace) -> int:
    settings = Settings.load(Path(args.config) if args.config else None)
    images = args.image or [r for refs in settings.images.values() for r in refs]
    if not images:
        images = ["nginx:1.29", "haproxy:3.2"]
    profiles = args.client_profile or settings.clients or list(DEFAULT_PROFILES)
    mutations = args.mutation if args.mutation is not None else settings.mutations
    base: dict[str, Any] | None = None
    if args.baseline:  # fail fast, before a long run, and with exit 2 (1 means "regression")
        try:
            base = _load_manifest(Path(args.baseline))
            validate_manifest(base)
        except (SystemExit, ValueError, jsonschema.ValidationError) as exc:
            reason = str(exc).removeprefix("error: ")
            print(f"error: unusable baseline {args.baseline}: {reason}", file=sys.stderr)
            return 2
    try:
        wanted, gates = split_fail_on(args.fail_on)
        selected = args.policy if args.policy is not None else settings.policies
        if gates:
            known = set(load_policies([Path(p) for p in [*settings.policy_dirs, *(args.policies_dir or [])]]))
            check_gates_can_fire(gates, known, set(selected))
    except (GateError, PolicyError) as exc:  # before a long run, and exit 2 like an unusable baseline
        print(f"error: {exc}", file=sys.stderr)
        return 2
    opts = RunOptions(
        inputs=[Path(p) for p in args.paths],
        images=images,
        output_dir=Path(args.output or settings.output_dir),
        client_image=args.client_image or settings.client_image,
        manifest=Path(args.manifest) if args.manifest else None,
        profiles=profiles,
        policies=args.policy if args.policy is not None else settings.policies,
        policy_dirs=[Path(p) for p in [*settings.policy_dirs, *(args.policies_dir or [])]],
        mutations=mutations,
        timeout=args.timeout or settings.timeout_seconds,
        pull=args.pull,
        verbose=args.verbose,
        profile_dirs=[Path(p) for p in [*settings.profile_dirs, *(args.profiles_dir or [])]],
        check_ticket_keys=args.check_ticket_keys,
        origin_config=Path(args.origin_config) if args.origin_config else None,
        origin_image=args.origin_image,
        command_line=["pq-gateway-harness", *sys.argv[1:]],
    )
    try:
        run_dir = execute_run(opts)
    except (RunError, DiscoveryError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    manifest = _load_manifest(run_dir)
    added = (manifest.get("policies") or {}).get("profiles_added")
    if added:
        print(f"note: also ran client profile(s) {', '.join(added)}, which the selected policies need")
    print(render_terminal(manifest))
    print(f"\nevidence bundle: {run_dir}")
    regressed = False
    if base is not None:
        comparison = compare(base, manifest)
        print("\n" + render_regressions(comparison, args.baseline))
        regressed = bool(comparison.regressions)
    seen = {v for r in manifest["results"] for v in r["baseline"]["verdicts"]}
    seen |= {m["verdict"] for r in manifest["results"] for m in r["mutations"]}
    hit = sorted(wanted & seen)
    if hit:
        print(f"exiting 1: found {', '.join(hit)} (--fail-on)", file=sys.stderr)
        return 1
    gate_hits = policy_hits(manifest, gates)
    if gate_hits:
        print("exiting 1: --fail-on policy gate matched:", file=sys.stderr)
        for line in gate_hits:
            print(f"  {line}", file=sys.stderr)
        return 1
    if regressed:
        print("exiting 1: regressions against the baseline (--baseline)", file=sys.stderr)
        return 1
    return 0


def cmd_demo(args: argparse.Namespace) -> int:
    from pq_gateway_harness.demo import DEMO_MUTATION, DEMO_POLICY, DEMO_PROFILES, evaluate, load_lock

    root = Path(args.root)
    try:
        lock = load_lock(root / "images.lock.json")
        corpus = root / "configs" / "demo"
        run_dir = execute_run(
            RunOptions(
                inputs=[corpus],
                images=[lock["nginx"], lock["haproxy"]],
                output_dir=Path(args.output),
                client_image=Settings.load(None).client_image,
                profiles=DEMO_PROFILES,
                mutations=[DEMO_MUTATION],
                policies=[DEMO_POLICY],
                pull=args.pull,
                command_line=["pq-gateway-harness", *sys.argv[1:]],
            )
        )
    except (RunError, DiscoveryError, ValueError, OSError, KeyError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    report = evaluate(_load_manifest(run_dir), run_dir)
    print(report.text)
    return 1 if report.failed else 0


def cmd_profiles(args: argparse.Namespace) -> int:
    try:
        registry = load_profiles([Path(p) for p in args.profiles_dir or []])
    except ProfileError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    for p in registry.values():
        groups = ":".join(p.groups) or "(default)"
        print(f"{p.id:16} v{p.version}  {'/'.join(p.offered_tls_versions):16} {groups}")
        if args.verbose:
            print(f"    {p.description}\n    openssl s_client {' '.join(p.argv())}")
    return 0


def cmd_policies(args: argparse.Namespace) -> int:
    try:
        registry = load_policies([Path(p) for p in args.policies_dir or []])
    except PolicyError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    for p in registry.values():
        accepts = " | ".join(p.accept_groups)
        print(f"{p.id:14} v{p.version}  client: {', '.join(p.profiles):18} accepts: {accepts}")
        if args.verbose:
            print(f"    {p.description}")
    return 0


def cmd_gate(args: argparse.Namespace) -> int:
    """Exit 0 pass, 1 a policy does not match, 2 evidence missing or invalid."""
    try:
        known = set(load_policies([Path(p) for p in args.policies_dir or []]))
    except PolicyError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_EVIDENCE
    bundle = Path(args.bundle)
    manifest, problem = load_bundle(bundle)
    if manifest is None:
        print(
            f"error: {problem}\ngate could not decide: evidence is missing or invalid (exit {EXIT_EVIDENCE})"
        )
        return EXIT_EVIDENCE
    bundle_dir = bundle if bundle.is_dir() else bundle.parent
    result = run_gate(manifest, bundle_dir, args.policy, known)
    if args.format == "sarif":
        try:
            log = build_sarif(
                manifest, bundle_dir, result, config_root=args.config_root, location_uri=args.location_uri
            )
        except SarifLocationError as exc:
            print(render_text(result), file=sys.stderr)
            print(f"error: {exc}\nno SARIF was written (exit {EXIT_EVIDENCE})", file=sys.stderr)
            return EXIT_EVIDENCE
        _emit(json.dumps(log, indent=2), args.output)
        print(f"gate exit {result.code}", file=sys.stderr)
    else:
        print(render_text(result))
    return result.code


def _emit(text: str, output: str | None) -> None:
    if output:
        Path(output).parent.mkdir(parents=True, exist_ok=True)
        Path(output).write_text(text + "\n", encoding="utf-8")
    else:
        print(text)


def cmd_report(args: argparse.Namespace) -> int:
    manifest = _load_manifest(Path(args.run))
    try:
        validate_manifest(manifest)
    except jsonschema.ValidationError as exc:
        print(
            f"error: {args.run}: bundle schema is not one this harness reads: {exc.message[:160]}",
            file=sys.stderr,
        )
        return 2
    if args.format == "sarif":
        run_dir = Path(args.run)
        try:
            log = build_sarif(
                manifest,
                run_dir if run_dir.is_dir() else run_dir.parent,
                config_root=args.config_root,
                location_uri=args.location_uri,
            )
        except SarifLocationError as exc:
            print(f"error: {exc}\nno SARIF was written", file=sys.stderr)
            return EXIT_EVIDENCE
        _emit(json.dumps(log, indent=2), args.output)
        return 0
    print(render_terminal(manifest))
    if args.markdown:
        Path(args.markdown).write_text(render_markdown(manifest), encoding="utf-8")
        print(f"\nwrote {args.markdown}")
    return 0


def cmd_diff(args: argparse.Namespace) -> int:
    changes = diff_runs(_load_manifest(Path(args.a)), _load_manifest(Path(args.b)), args.verbose)
    if args.json:
        print(json.dumps(changes, indent=2))
    else:
        print(render_diff(changes))
    if any(c.get("policy_regression") for c in changes):
        print("exiting 1: a policy went from MATCHES to DOES_NOT_MATCH", file=sys.stderr)
        return 1
    return 1 if changes and args.fail_on_change else 0


def cmd_verify(args: argparse.Namespace) -> int:
    from pq_gateway_harness.reporting.verify import verify_bundle

    run_dir = Path(args.run)
    if run_dir.is_file():
        run_dir = run_dir.parent
    try:
        report = verify_bundle(run_dir)
    except (OSError, ValueError) as exc:
        print(f"error: cannot read {run_dir}: {exc}", file=sys.stderr)
        return 2
    for line in report.passed:
        print(f"ok       {line}")
    for line in report.warnings:
        print(f"warning  {line}")
    for line in report.errors:
        print(f"FAIL     {line}")
    print(
        f"\n{'bundle is consistent' if report.ok else 'bundle has problems'}: "
        f"{len(report.passed)} passed, {len(report.warnings)} warning(s), {len(report.errors)} error(s)"
    )
    return 0 if report.ok else 1


def cmd_redact(args: argparse.Namespace) -> int:
    try:
        out = redact_bundle(Path(args.run), Path(args.output) if args.output else None)
    except FileExistsError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    print(f"redacted copy: {out}\nBest-effort only: read it before sharing. See docs/privacy.md.")
    return 0


def cmd_diagnose(args: argparse.Namespace) -> int:
    from pq_gateway_harness.diagnose import diagnose

    settings = Settings.load()
    docker = Docker()
    try:
        docker.require()
    except DockerUnavailable as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    client = args.client_image or settings.client_image
    if not docker.image_exists(client):
        print("error: run 'pq-gateway-harness init' first", file=sys.stderr)
        return 2
    report = diagnose(docker, client, args.image)
    text = json.dumps(report, indent=2)
    if args.output:
        Path(args.output).write_text(text + "\n", "utf-8")
    print(text)
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="pq-gateway-harness",
        description="Reproducible compatibility and mutation testing for post-quantum TLS gateway configs, "
        "using deterministic TLS client profiles and real TLS handshakes.",
    )
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = p.add_subparsers(dest="command", required=True)

    s = sub.add_parser("init", help="write .pq-gateway-harness.yaml and build the TLS client image")
    s.add_argument("--rebuild", action="store_true", help="rebuild the client image")
    s.add_argument("--pull", action="store_true", help="pull missing gateway images")
    s.set_defaults(fn=cmd_init)

    s = sub.add_parser("validate", help="static checks on configs; starts nothing")
    s.add_argument("paths", nargs="+")
    s.add_argument("--manifest")
    s.set_defaults(fn=cmd_validate)

    s = sub.add_parser("run", help="start each config offline, probe it, apply mutations")
    s.add_argument("paths", nargs="+", help="config files, directories, or a manifest.yaml")
    s.add_argument("--image", action="append", help="gateway image (repeatable), e.g. nginx:1.29")
    s.add_argument(
        "--client-profile",
        action="append",
        help="client profile id (repeatable; default: the five built-in profiles; see 'profiles')",
    )
    s.add_argument(
        "--mutation",
        action="append",
        help=f"mutation id (repeatable): all, {', '.join(MUTATIONS)}; aliases: "
        + ", ".join(f"{a}={c}" for a, c in ALIASES.items()),
    )
    s.add_argument("--output", help="results directory (default: results)")
    s.add_argument("--manifest")
    s.add_argument(
        "--profiles-dir",
        action="append",
        help="directory of extra client-profile YAML files (repeatable); see docs/client-profiles.md",
    )
    s.add_argument(
        "--check-ticket-keys",
        action="store_true",
        help="add a note for configs that terminate TLS with no session ticket key (resumption performance; "
        "the negotiated group is unaffected, see docs/experiments/08-restart-and-ticket-rotation.md)",
    )
    s.add_argument(
        "--policy",
        action="append",
        help="evaluate a named key-exchange policy against the observed baseline handshakes "
        "(repeatable; see 'policies'). Runs the client profiles it needs.",
    )
    s.add_argument(
        "--policies-dir",
        action="append",
        help="directory of extra policy YAML files (repeatable); see docs/policies.md",
    )
    s.add_argument("--config", help=f"project file (default: ./{PROJECT_FILE})")
    s.add_argument("--client-image")
    s.add_argument("--timeout", type=int)
    s.add_argument("--pull", action="store_true", help="pull missing gateway images (never implicit)")
    s.add_argument(
        "--origin-config",
        help="TLS origin config behind each edge config; origin group is read from the origin log",
    )
    s.add_argument(
        "--origin-image",
        help="image for --origin-config (default: the run image for that gateway)",
    )
    s.add_argument(
        "--fail-on",
        action="append",
        metavar="VERDICT",
        help="exit 1 if this verdict appears, e.g. MUTATION_NOT_DETECTED, or if a policy reaches a state: "
        "policy:<policy-id>:<matches|does-not-match|not-evaluated>, e.g. policy:cnsa-kex:does-not-match "
        "(the policy must be selected with --policy)",
    )
    s.add_argument(
        "--baseline",
        metavar="RUN",
        help="earlier results/<run-id> to compare against; exit 1 if any result got worse",
    )
    s.add_argument("--verbose", action="store_true")
    s.set_defaults(fn=cmd_run)

    s = sub.add_parser("demo", help="run the flagship demo on pinned images and check the results")
    s.add_argument("--root", default=".", help="repository root holding images.lock.json and configs/demo")
    s.add_argument("--output", default="results")
    s.add_argument("--pull", action="store_true", help="pull the pinned images if missing")
    s.set_defaults(fn=cmd_demo)

    s = sub.add_parser("profiles", help="list and validate client profiles")
    s.add_argument("--profiles-dir", action="append", help="extra profile directory (repeatable)")
    s.add_argument("--verbose", action="store_true", help="show descriptions and the generated command")
    s.set_defaults(fn=cmd_profiles)

    s = sub.add_parser("report", help="show a run's results")
    s.add_argument("run", help="results/<run-id> directory or manifest.json")
    s.add_argument("--markdown", help="also write the Markdown report to this file")
    s.add_argument(
        "--format", choices=["text", "sarif"], default="text", help="sarif: config findings as SARIF 2.1.0"
    )
    s.add_argument("--output", help="with --format sarif, write the SARIF here instead of stdout")
    s.add_argument(
        "--config-root", help="sarif: repo-relative directory holding the configs (result locations)"
    )
    s.add_argument(
        "--location-uri", help="sarif: repo-relative file to use for results with no better location"
    )
    s.set_defaults(fn=cmd_report)

    s = sub.add_parser("diff", help="compare two runs")
    s.add_argument("a")
    s.add_argument("b")
    s.add_argument("--json", action="store_true")
    s.add_argument("--fail-on-change", action="store_true")
    s.add_argument("--verbose", action="store_true", help="list each coverage cell present in one run only")
    s.set_defaults(fn=cmd_diff)

    s = sub.add_parser("policies", help="list the named key-exchange policies")
    s.add_argument("--policies-dir", action="append", help="extra policy directory (repeatable)")
    s.add_argument("--verbose", "-v", action="store_true")
    s.set_defaults(fn=cmd_policies)

    s = sub.add_parser(
        "gate", help="judge a saved bundle against named policies (exit 0 pass, 1 fail, 2 evidence missing)"
    )
    s.add_argument("bundle", help="a results/<run-id> directory (or its manifest.json)")
    s.add_argument("--policy", action="append", required=True, help="policy id (repeatable)")
    s.add_argument("--policies-dir", action="append", help="extra policy directory (repeatable)")
    s.add_argument("--format", choices=["text", "sarif"], default="text")
    s.add_argument("--output", help="with --format sarif, write the SARIF here instead of stdout")
    s.add_argument(
        "--config-root", help="sarif: repo-relative directory holding the configs (result locations)"
    )
    s.add_argument(
        "--location-uri", help="sarif: repo-relative file to use for results with no better location"
    )
    s.set_defaults(fn=cmd_gate)

    s = sub.add_parser("verify", help="check that a results bundle is internally consistent (no re-run)")
    s.add_argument("run")
    s.set_defaults(fn=cmd_verify)

    s = sub.add_parser("redact", help="write a best-effort redacted copy of a results bundle")
    s.add_argument("run")
    s.add_argument("--output")
    s.set_defaults(fn=cmd_redact)

    s = sub.add_parser("diagnose", help="measure image facts: paths, directives, PQ capability")
    s.add_argument("--image", action="append", required=True)
    s.add_argument("--client-image")
    s.add_argument("--output")
    s.set_defaults(fn=cmd_diagnose)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    code: int = args.fn(args)
    return code


if __name__ == "__main__":
    raise SystemExit(main())
