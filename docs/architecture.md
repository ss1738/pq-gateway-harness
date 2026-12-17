# Architecture

Design note, last checked against v0.3.0 on 2026-12-17 UTC; it does not describe the policy gate, SARIF
output or the GitHub Action (see [policies.md](policies.md) and [github-action.md](github-action.md)). The harness is a Python CLI that drives the `docker` command. It has no
daemon, database or service.

## One config, one image: what happens

```text
discover -> static pre-checks -> gateway syntax check -> start (no network) -> wait for TLS port
         -> run each client profile -> parse -> verdicts -> (for each mutation: repeat on a copy)
```

1. **Discover** (`config/discovery.py`). Files, directories or a `manifest.yaml`. A stable id is
   `<gateway>-<sha256[:12]>`, or the manifest `id`. Fragments that are not complete gateway configs
   are skipped.
2. **Pre-checks** (`docker/session.py`). Unrendered template markers, and exactly one TLS port
   (auto-detected, or `port:` in the manifest). Failures are `CONFIG_VALIDATION_ERROR`.
3. **Syntax check.** The gateway's own checker in a throwaway container: `nginx -t`,
   `haproxy -c`. Failures are `CONFIG_VALIDATION_ERROR` with a root-cause category.
4. **Start.** A detached container with `--network none`, the config mounted read-only, and a
   throwaway certificate at `/etc/pqgh/`. If the process exits or never listens, that is
   `CONFIG_START_FAILED`. The check passing and the start failing are different facts.
5. **Probe.** For each client profile, a second container joins the gateway's network namespace
   (`--network container:<gateway>`) and runs `openssl s_client -trace`. Both containers have no
   route out.
6. **Parse** (`tls/parse.py`). The client's own report (`Negotiated TLS1.3 group`, or `Peer Temp
   Key` for TLS 1.2) and the ServerHello `key_share` from the trace, which is the server's actual
   selection on the wire. If the two disagree the outcome carries a note.
7. **Verdicts** (`results/verdicts.py`). Pure functions over the parsed outcomes.
8. **Diagnose** (`diagnostics/`). For each run that did not start: classify, extract error lines and
   location, verify conditions in the image, compare with the official image
   (`knowledge/official_images.json`), assign owner and confidence. A LOW diagnosis never
   adds a verdict. See [diagnostics.md](diagnostics.md).
9. **Provenance** (`provenance.py`). `environment.json`: harness commit and dirty state, host,
   Docker, image digests, build flags, profile versions, mutation registry hash.

## Why a real client

Group negotiation depends on both ends. A config directive does not guarantee a handshake outcome,
so the harness completes a real TLS handshake and does not infer a negotiation outcome from config text.
(It does read config text for static checks, such as shadowed settings and obsolete group names, and says so.)
The client image is built locally (`init`) from `debian:trixie-slim` plus the `openssl` package,
which is OpenSSL 3.5 and so can offer `X25519MLKEM768`. Its version is recorded in the manifest.

## Client profiles

Profiles are declarative YAML files (schema version 1), generated into `openssl s_client` commands, and
verified against the ClientHello that was actually sent. They are deterministic generated profiles, not
recordings of real clients. See [client-profiles.md](client-profiles.md) for the five built-in profiles,
the format, how to add one, and the per-handshake evidence.

## PQ capability probe

Per image, the harness starts a minimal config that explicitly requests `X25519MLKEM768` and
handshakes with the `pq-only` client. If it works, the image is PQ-capable. If the gateway rejects
the group (`SSL_CTX_set1_curves_list ... cannot be set`) the image is not. This is measured, not read
from a version table, so it covers custom builds. When a baseline does not negotiate hybrid on an
incapable image the verdict is `IMAGE_CAPABILITY_MISSING` rather than `PQ_HYBRID_NOT_NEGOTIATED`.

## Direct container exposure vs a reverse-proxy path

By default the client talks to the TLS listener of the config under test. When a manifest or
`--origin-config` names an origin, the origin starts with `--network none` and the edge joins that
namespace. The origin-leg group is read from the origin log after a request through the edge; it is
not inferred from the origin config. See [origin-leg.md](origin-leg.md). Without an origin, mapping
upstream names with `add_hosts:` lets a config start, but nothing listens upstream, so only the
client handshake is verified.

## TLS backends

The probe works for any backend the gateway is built with (OpenSSL, AWS-LC, BoringSSL, LibreSSL).
Backend and version are detected from `nginx -V`, `openssl version` and `haproxy -vv` and recorded,
but only OpenSSL images have been exercised so far. Directive spelling for non-OpenSSL builds
(for example group names) may differ; the classifier will report `tls_library_limitation`.

## Module map

| Module | Responsibility |
|---|---|
| `config/` | Discovery, manifest, project file. |
| `gateways/` | Per-gateway knowledge: paths, check and run commands, port and certificate parsing. |
| `docker/` | CLI wrapper (records every command), failure classifier, image inspection, session. |
| `tls/`, `clients/` | Output parser, origin-log parser, and client profiles. |
| `mutations/` | Text transformations and detection rules. |
| `results/` | Verdict logic and the JSON Schema. |
| `diagnostics/`, `knowledge/` | Evidence-backed startup-failure diagnosis; recorded official-image facts. |
| `provenance.py` | Run environment record. |
| `reporting/coverage.py`, `reporting/verify.py` | Mutation coverage; bundle consistency check. |
| `reporting/` | Markdown and terminal reports, `diff`, `redact`. |
| `orchestrate.py`, `cli/` | The run loop and the command line. |
