"""Human-readable reports from a manifest."""

from __future__ import annotations

from pathlib import Path
from typing import Any

INTERPRETING = """\
## Interpreting results

These verdicts describe **what happened in a local, offline test**: this config, on this image,
with these client profiles. They are not a security assessment.

- A config that **starts** is not a config that **negotiates PQ**. Those are separate verdicts.
- `PQ_HYBRID_NEGOTIATED` means at least one test client completed a handshake that used a hybrid
  group. It says nothing about real clients, CDNs, load balancers or upstream hops.
- `MUTATION_DETECTED` means the harness noticed the change. It does not mean the config is secure.
- `MUTATION_NOT_DETECTED` can mean a real blind spot, or that no client had PQ protection to lose.
- `NO_PQ_CAPABILITY_IN_IMAGE` means the gateway image itself cannot negotiate X25519MLKEM768
  (measured by a probe), so no config can make it do so.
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
    return "\n".join(out)
