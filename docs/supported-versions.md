# Supported versions

Built only from things that were run. Where something was not measured, the cell says so. "Full" means the
baseline, mutation, policy and diagnosis tests ran against it. Dates are when it was last run.

## Gateways

| Gateway | Exact version measured | TLS library | Level | What was run | Last run |
|---|---|---|---|---|---|
| nginx 1.29 | 1.29.8 | OpenSSL 3.5.5 | **Full** | The whole integration suite and `make demo`, in CI and locally. All four hybrid groups served. | 2026-12-10 |
| HAProxy 3.2 | 3.2.28 | OpenSSL 3.5.9 | **Full** | The same. All four hybrid groups served. | 2026-12-10 |
| HAProxy 3.0 | 3.0.32 | OpenSSL 3.5.9 | Diagnosis only | Start-up keyword probes and one diagnosis test (`tests/integration/test_diagnostics_versions.py`). Run locally; **skipped in CI**, which does not pull this image. No handshake or mutation run. | 2026-12-10 |
| HAProxy 2.8 | 2.8.33 | OpenSSL 3.5.9 | Diagnosis only | The same as 3.0. It rejects `ssl-default-server-curves`. | 2026-12-10 |
| nginx 1.27 | 1.27.5 | OpenSSL 3.0.16 | Diagnosis only | Measured with `diagnose` on 2026-12-09: rejects a config naming `X25519MLKEM768`. The real error text is a unit-test fixture. No integration test. | 2026-12-09 |
| nginx 1.25 | 1.25.5 | OpenSSL 3.0.11 | Diagnosis only | The same as 1.27. | 2026-12-09 |
| Anything else (other versions, other builds, distribution packages, your own images) | not measured | not measured | **Unsupported** | The harness runs them, and records what it sees, but no claim is made about them. | n/a |

Image digests for each row are in [known-issues.md](known-issues.md) and `images.lock.json`. A tag such as
`nginx:1.29` can move; the table is about the digests recorded there, and the demo and CI pull by digest.

## Client

| Component | Version measured | Level | Evidence |
|---|---|---|---|
| OpenSSL client (`pqgh-client:0.1`, built from `debian:trixie-slim` plus the `openssl` package) | 3.5.10 | **The only client used.** Every result in this project comes from it. | `evidence/client-openssl-groups.txt` |

The base image is pinned by digest (`debian:trixie-slim@sha256:8aa5a7bf...`), but `apt-get` still installs
whatever `openssl` package the Debian mirror serves at build time, so a rebuild can change the OpenSSL
version. The version is recorded in every bundle's manifest. With the pinned base, a build on 2026-12-10
gave OpenSSL 3.5.10 and the same six ML-KEM groups (`evidence/client-pinned-base-build.txt`). Another client may order or
choose groups differently, and none was tried.

## Docker and host

| Component | Version measured | Level | Evidence |
|---|---|---|---|
| Docker Desktop (Engine) | 28.3.3, `linux/arm64` | Local development host (macOS, arm64), where every measurement in this repository was taken. | `evidence/environment-and-unknown-schema.txt` |
| Docker on GitHub Actions `ubuntu-latest` | **not measured** | CI runs the integration suite and the demo there and they pass, but the Docker version and architecture were not recorded. | none |
| Docker Engine older than 28 | **not measured** | Unsupported. | none |

## Python

| Python | Level | Evidence |
|---|---|---|
| 3.12 | CI (lint, types, unit, integration, demo) | `.github/workflows/ci.yml` |
| 3.11.15, 3.13.5, 3.15.0 | Unit tests only, run locally. Not in CI. | `evidence/python-versions.txt` |
| Anything else | Not measured. `pyproject.toml` asks for 3.11 or newer. | n/a |
