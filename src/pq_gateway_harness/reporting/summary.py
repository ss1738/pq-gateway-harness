"""Human-readable reports from a manifest."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from pq_gateway_harness.reporting.coverage import (
    compute_coverage,
    render_markdown_coverage,
    render_terminal_coverage,
)
from pq_gateway_harness.reporting.policies import (
    compute_policy_report,
    render_markdown_policies,
    render_terminal_policies,
)

INTERPRETING = """\
## Interpreting results

These verdicts describe **what happened in a local, offline test**: this config, on this image,
with these client profiles. They are not a security assessment.

- A config that **starts** is not a config that **negotiates PQ**. Those are separate verdicts.
- `PQ_HYBRID_NEGOTIATED` means at least one test client completed a handshake that used a hybrid
  group. It says nothing about real clients, CDNs, load balancers or upstream hops.
- `MUTATION_DETECTED` means the harness noticed the change. It does not mean the config is secure.
- `MUTATION_NOT_DETECTED` can mean a real blind spot, or that no client had PQ protection to lose.
- `IMAGE_CAPABILITY_MISSING` means the gateway image itself cannot negotiate X25519MLKEM768
  (measured by a probe), so no config can make it do so.
- Origin-leg verdicts appear only when an origin was named. The origin group comes from the
  origin log after a request through the edge. A missing group is `ORIGIN_LEG_NOT_OBSERVED`,
  never inferred from the origin config. A hybrid client handshake with a classical origin
  handshake is `CLIENT_HYBRID_ORIGIN_NOT_HYBRID`. That split is an observation, not a
  statement about any CDN or Cloudflare Tunnel.
- Nothing here certifies a system as secure or "quantum-proof".
"""


def _status(result: dict[str, Any]) -> str:
    start = result["baseline"]["start"]
    if start["started"]:
        return "started"
    cat = (start.get("failure") or {}).get("category", "?")
    return f"{result['baseline']['verdicts'][0]}: {cat}"


def _group(result: dict[str, Any], profile: str) -> str:
    for p in result["baseline"]["profiles"]:
        if p["profile"] == profile:
            return (
                f"{p['tls_version']} {p['negotiated_group']}"
                if p["handshake_ok"]
                else f"failed (alert {p['alert']})"
            )
    return "-"


def _handshake_sections(manifest: dict[str, Any]) -> list[str]:
    """Client profiles used, then per-config handshakes: exact offer, observation, reason."""
    seen: dict[str, dict[str, Any]] = {}
    for r in manifest["results"]:
        for p in r["baseline"]["profiles"]:
            if p.get("client_profile"):
                seen.setdefault(p["profile"], p["client_profile"])
    if not seen:
        return []
    lines = [
        "",
        "## Client profiles",
        "",
        "Deterministic, generated profiles: each declares an offer, a real TLS client sends it, and the",
        "harness checks the ClientHello that was actually sent. They are not recordings of real clients.",
        "",
        "| Profile | Version | Source | TLS versions | Groups offered, in order | Key shares |",
        "|---|---|---|---|---|---|",
    ]
    for pid, c in seen.items():
        lines.append(
            f"| `{pid}` | {c['profile_version']} | {c['source']} | {', '.join(c['tls_versions'])} | "
            f"{', '.join(c['groups']) or 'default'} | {', '.join(c['key_shares']) or '-'} |"
        )
    lines += ["", "## Handshakes (baseline)", ""]
    for r in manifest["results"]:
        probes = [p for p in r["baseline"]["profiles"] if p.get("client_profile")]
        if not probes:
            continue
        lines += [
            f"### {r['config_id']} on `{r['image_ref']}`",
            "",
            "| Profile | Negotiated | Server selected | Alert | Offer verified | Why |",
            "|---|---|---|---|---|---|",
        ]
        for p in probes:
            got = f"{p['tls_version']} {p['negotiated_group']}" if p["handshake_ok"] else "handshake failed"
            verified = {True: "yes", False: "NO", None: "not seen"}[p["offer_verified"]]
            lines.append(
                f"| `{p['profile']}` | {got} | {p.get('server_hello_group') or '-'} | "
                f"{p['alert'] if p['alert'] is not None else '-'} | {verified} | {p['explanation']} |"
            )
        lines.append("")
    return lines


def render_markdown(manifest: dict[str, Any]) -> str:
    run, s = manifest["run"], manifest["summary"]
    lines = [
        f"# PQ Gateway Harness run {run['id']}",
        "",
        f"Tool {manifest['tool']['version']} | {run['started_utc']} | "
        f"{manifest['host']['os']} {manifest['host']['arch']} | "
        f"Docker {manifest['docker']['server_version']}",
        "",
        INTERPRETING,
        "## Images",
        "",
        "| Image | Gateway version | TLS library | Digest | Can negotiate hybrid? |",
        "|---|---|---|---|---|",
    ]
    for img in manifest["images"]:
        tls = img["tls_library"]
        cap = img["pq_capability"]
        digest = (img.get("repo_digests") or [img.get("id") or "-"])[0]
        verdict = {True: "yes", False: "NO", None: "unknown"}[cap["capable"]]
        lines.append(
            f"| `{img['ref']}` | {img['gateway_version']} | {tls['name']} {tls['version']} | "
            f"`{str(digest)[:40]}` | {verdict}: {cap['evidence']} |"
        )
    lines += [
        "",
        "## Results",
        "",
        "| Config | Image | Start | Verdicts | browser-like | classical-only | hybrid-removal |",
        "|---|---|---|---|---|---|---|",
    ]
    for r in manifest["results"]:
        hr = next((m for m in r["mutations"] if m["mutation"] == "hybrid-removal"), None)
        lines.append(
            f"| {r['config_id']} | `{r['image_ref']}` | {_status(r)} | "
            f"{', '.join(r['baseline']['verdicts'])} | {_group(r, 'browser-like')} | "
            f"{_group(r, 'classical-only')} | {hr['verdict'] if hr else '-'} |"
        )
    origin_rows = [r for r in manifest["results"] if r["baseline"].get("origin_leg")]
    if origin_rows:
        lines += [
            "",
            "## Origin-leg TLS",
            "",
            "The origin group is read from the origin gateway's log after an HTTP request through the edge.",
            "It is not inferred from the origin config, and a direct handshake to the origin is not the",
            "edge-to-origin ClientHello.",
            "",
            "| Config | Image | Client group | Origin group | "
            "Origin hybrid? | HTTP through edge | Verdicts |",
            "|---|---|---|---|---|---|---|",
        ]
        for r in origin_rows:
            leg = r["baseline"]["origin_leg"]
            origin_verdicts = [
                v
                for v in r["baseline"]["verdicts"]
                if v.startswith("ORIGIN_") or v == "CLIENT_HYBRID_ORIGIN_NOT_HYBRID"
            ]
            hybrid = {True: "yes", False: "NO", None: "not observed"}[leg.get("origin_hybrid")]
            lines.append(
                f"| {r['config_id']} | `{r['image_ref']}` | {leg.get('client_group') or '-'} | "
                f"{leg.get('origin_group') or '-'} | {hybrid} | "
                f"{'yes' if leg.get('http_through_edge') else 'NO'} | "
                f"{', '.join(origin_verdicts) or '-'} |"
            )
    lines += _handshake_sections(manifest)
    coverage = compute_coverage(manifest)
    if coverage["mutations"]:
        lines += render_markdown_coverage(coverage)
    policy_report = compute_policy_report(manifest)
    if policy_report["cells"]:
        lines += render_markdown_policies(policy_report)
    findings = _config_findings(manifest)
    if findings:
        lines += ["", "## Config findings", ""]
        for label, f in findings:
            lines += ["```text", *_finding_lines(label, f), "```", ""]
    diags = _diagnoses(manifest)
    if diags:
        lines += ["", "## Startup failures", ""]
        for label, d in diags:
            lines += [f"### {label}: {d['category']} ({d['confidence']})", "", "```text"]
            lines += _diagnosis_lines(label, d)[1:]
            lines += ["```", ""]
    hr = s["hybrid_removal"]
    denominator = hr["detected"] + hr["not_detected"]
    lines += [
        "",
        "## Key metric",
        "",
        f"Hybrid-removal mutations detected, among configs whose baseline negotiated hybrid: "
        f"**{hr['detected']} of {denominator}**"
        + f" Not counted: {hr['invalid']} where the mutation did not apply (for example no hybrid "
        f"in the baseline) and {hr.get('baseline_not_startable', 0)} where the baseline did not start.",
        "",
        f"Configs run: {s['configs_run']}; started: {s['configs_started']}; "
        f"baseline negotiated hybrid: {s['baseline_hybrid']}.",
        "",
        "## Mutation details",
        "",
    ]
    for r in manifest["results"]:
        for m in r["mutations"]:
            lines.append(
                f"- `{r['config_id']}` on `{r['image_ref']}`, **{m['mutation']}**: "
                f"{m['verdict']} ({m.get('reason', '')})"
            )
    return "\n".join(lines) + "\n"


def write_summary(manifest: dict[str, Any], path: Path) -> None:
    path.write_text(render_markdown(manifest), encoding="utf-8")


def _config_findings(manifest: dict[str, Any]) -> list[tuple[str, dict[str, Any]]]:
    """(label, finding) for every result that carries a config finding (schema 1.4)."""
    return [
        (f"{r['config_id']} on {r['image_ref']}", f)
        for r in manifest["results"]
        for f in r.get("config_findings", [])
    ]


def _finding_lines(label: str, f: dict[str, Any]) -> list[str]:
    lines = [f"{f['id']} [{f['state']}, confidence {f['confidence']}] {label}", f"  {f['reason']}"]
    lines += [f"  Config line {c['line']}: {c['text']}" for c in f["configured"]]
    return lines


def _diagnoses(manifest: dict[str, Any]) -> list[tuple[str, dict[str, Any]]]:
    """(label, diagnosis) for every baseline and mutated run that failed to start."""
    found: list[tuple[str, dict[str, Any]]] = []
    for r in manifest["results"]:
        diag = r["baseline"]["start"].get("diagnosis")
        if diag:
            found.append((r["config_id"], diag))
        for m in r["mutations"]:
            diag = (m.get("start") or {}).get("diagnosis")
            if diag:
                found.append((f"{r['config_id']} [{m['mutation']}]", diag))
    return found


def _diagnosis_lines(label: str, d: dict[str, Any]) -> list[str]:
    loc = d.get("location") or {}
    category = "unclassified" if d["category"] == "UNKNOWN_STARTUP_FAILURE" else d["pattern_category"]
    out = [f"{label}  START_FAILED  {category}  owner={d['owner']}  {d['confidence']}"]
    if loc.get("line"):
        directive = loc.get("directive") or d.get("subject") or ""
        out.append(f"  {Path(loc['file']).name}:{loc['line']}  {directive}")
    elif d.get("subject"):
        out.append(f"  {d['subject']}")
    if d["error_lines"]:
        out.append(f"  Error: {d['error_lines'][0]['text']}")
    for line in d.get("measured", []):
        out.append(f"  Measured: {line}")
    if not d.get("verified"):
        out.append("  Verified: nothing independently verified (not verified)")
    off = d["expected_in_official_image"]
    if off["detail"]:
        out.append(f"  Official image: {off['status']}: {off['detail']}")
    prefix = "Likely: " if d["confidence"] == "LOW" else ""
    out.append(f"  Why: {prefix}{d['explanation']}")
    out.append(f"  Next: {d['suggested_action']}")
    out.append(f"  Evidence: {d.get('stderr_path') or '-'}  ({d.get('path') or 'diagnostics/'})")
    if d["confidence"] == "LOW":
        out.append(
            "  Uncertain: LOW confidence; the cause is not established. Treat as a lead, not a finding."
        )
    return out


def render_terminal(manifest: dict[str, Any]) -> str:
    rows = [("CONFIG", "IMAGE", "START", "PQ / FALLBACK", "MUTATIONS")]
    for r in manifest["results"]:
        start = _status(r).replace("CONFIG_", "")
        verdicts = " ".join(
            v.replace("CLASSICAL_FALLBACK_", "FALLBACK_").replace("PQ_HYBRID_", "HYBRID_")
            for v in r["baseline"]["verdicts"]
            if not v.startswith("CONFIG_")
        )
        muts = " ".join(f"{m['mutation']}={m['verdict'].replace('MUTATION_', '')}" for m in r["mutations"])
        rows.append((r["config_id"], r["image_ref"], start, verdicts or "-", muts or "-"))
    widths = [max(len(row[i]) for row in rows) for i in range(5)]
    out = ["  ".join(cell.ljust(widths[i]) for i, cell in enumerate(row)).rstrip() for row in rows]
    hr = manifest["summary"]["hybrid_removal"]
    out += [
        "",
        f"hybrid-removal detected: {hr['detected']} of {hr['detected'] + hr['not_detected']} "
        f"(configs whose baseline negotiated hybrid); not applicable: {hr['invalid']}; "
        f"baseline did not start: {hr.get('baseline_not_startable', 0)}",
        "These are test verdicts, not a security assessment.",
    ]
    for label, d in _diagnoses(manifest):
        out += ["", *_diagnosis_lines(label, d)]
    for label, f in _config_findings(manifest):
        out += ["", *_finding_lines(label, f)]
    coverage = compute_coverage(manifest)
    if coverage["mutations"]:
        out += ["", render_terminal_coverage(coverage)]
    policy_report = compute_policy_report(manifest)
    if policy_report["cells"]:
        out += ["", render_terminal_policies(policy_report)]
    return "\n".join(out)
