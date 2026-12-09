# PQ Gateway Harness

Reproducible compatibility and mutation testing for post-quantum TLS gateway configurations.

It starts your nginx or HAProxy config in a container with **no network**, connects to it with real
OpenSSL clients, and records which key-exchange group each client actually negotiated. Then it makes
controlled changes to a copy of the config (for example, removing `X25519MLKEM768`) and checks that
the change is visible in client behaviour. Everything is saved as an evidence bundle you can re-read,
diff and share.

Status: **v0.1, early.** nginx and HAProxy only. Local only.

## What it does not do

- It does **not** say a config is secure, and it is not a scanner or a penetration-testing tool. It
  never connects to anything except the container it started itself.
- It does **not** certify "quantum-proof". A passing run says what happened in one offline test.
- It does **not** test CDNs, cloud load balancers, upstream hops, QUIC, certificates or client
  authentication. A handshake that completes is not production safety.
- It does **not** upload anything. No telemetry, no accounts. See [docs/privacy.md](docs/privacy.md).

## Why the image and the TLS library matter

Whether a config negotiates hybrid post-quantum key exchange depends on three things, not one: the
config, the gateway version, and the TLS library it is linked against. The same `ssl_ecdh_curve`
line behaves differently on `nginx:1.25` (OpenSSL 3.0, no ML-KEM, the config is **rejected**) and
`nginx:1.29` (OpenSSL 3.5, works). The harness records image digests, gateway version and TLS
library for every run, and measures per image whether hybrid is possible at all.

## Quickstart

Needs Docker and Python 3.11+.

```bash
git clone https://github.com/ss1738/pq-gateway-harness && cd pq-gateway-harness
docker pull nginx:1.29 && docker pull haproxy:3.2     # the harness never pulls implicitly
make setup        # venv, install, build the local TLS client image (needs network once)
make run-demo     # about 15 seconds, fully offline
```

Example output (real, from the bundled synthetic configs):

```text
CONFIG                         IMAGE        START                                  PQ / FALLBACK                             MUTATIONS
nginx-hybrid-explicit          nginx:1.29   started                                HYBRID_NEGOTIATED FALLBACK_PRESERVED      hybrid-removal=DETECTED
nginx-hybrid-default           nginx:1.29   started                                HYBRID_NEGOTIATED FALLBACK_PRESERVED      hybrid-removal=DETECTED
nginx-classical-only           nginx:1.29   started                                HYBRID_NOT_NEGOTIATED FALLBACK_PRESERVED  hybrid-removal=INVALID
nginx-tls12-only-no-pq         nginx:1.29   started                                HYBRID_NOT_NEGOTIATED FALLBACK_PRESERVED  hybrid-removal=INVALID
nginx-missing-certificate      nginx:1.29   VALIDATION_ERROR: missing_certificate  -                                         hybrid-removal=BASELINE_NOT_STARTABLE
nginx-missing-include          nginx:1.29   VALIDATION_ERROR: missing_include      -                                         hybrid-removal=BASELINE_NOT_STARTABLE
nginx-unknown-directive        nginx:1.29   VALIDATION_ERROR: unknown_directive    -                                         hybrid-removal=BASELINE_NOT_STARTABLE
haproxy-hybrid-explicit        haproxy:3.2  started                                HYBRID_NEGOTIATED FALLBACK_PRESERVED      hybrid-removal=DETECTED
haproxy-errorfile-standard     haproxy:3.2  started                                HYBRID_NEGOTIATED FALLBACK_PRESERVED      hybrid-removal=DETECTED
haproxy-unix-socket            haproxy:3.2  START_FAILED: unix_socket_runtime_dir  -                                         hybrid-removal=BASELINE_NOT_STARTABLE
haproxy-unix-socket-tmpfs      haproxy:3.2  started                                HYBRID_NEGOTIATED FALLBACK_PRESERVED      hybrid-removal=DETECTED
haproxy-errorfile-debian-path  haproxy:3.2  VALIDATION_ERROR: missing_errorfile    -                                         hybrid-removal=BASELINE_NOT_STARTABLE

hybrid-removal detected: 5 of 5 (configs whose baseline negotiated hybrid); not applicable: 2; baseline did not start: 5
These are test verdicts, not a security assessment.
```

Your own configs:

```bash
pq-gateway-harness validate ./my-configs                  # static checks, starts nothing
pq-gateway-harness run ./my-configs --image nginx:1.29 --image haproxy:3.2 \
    --mutation hybrid-removal --output results/
pq-gateway-harness report results/<run-id> --markdown report.md
pq-gateway-harness diff results/<run-a> results/<run-b>   # what changed between two runs
pq-gateway-harness run ./my-configs --baseline results/<known-good-run>   # exit 1 if anything got worse
pq-gateway-harness redact results/<run-id>                # best-effort copy for sharing
pq-gateway-harness diagnose --image haproxy:2.8           # measure image facts (paths, directives, ML-KEM)
```

Commands: `init`, `validate`, `run`, `report`, `diff`, `redact`, `diagnose`.

## Interpreting results

**A passing run is not a security certification.** Read each verdict literally:

| Verdict | What it means | What it does not mean |
|---|---|---|
| `CONFIG_VALIDATION_ERROR` | The gateway's own syntax check (or a pre-check) rejected the config. The root-cause category is recorded. | That the config is wrong in production; it may just need files the test did not have. |
| `CONFIG_START_FAILED` | The check passed but the process did not run or never listened. | |
| `PQ_HYBRID_NEGOTIATED` | At least one test client completed a handshake using a hybrid group. | That real clients, CDNs or upstream hops do. |
| `PQ_HYBRID_NOT_NEGOTIATED` | The config started on a PQ-capable image but no client got hybrid. | That this is a bug; it may be intended. |
| `NO_PQ_CAPABILITY_IN_IMAGE` | A probe showed this image cannot negotiate X25519MLKEM768 at all. | That the config is at fault. |
| `CLASSICAL_FALLBACK_PRESERVED` | The classical-only client completed a handshake. | That every legacy client will. |
| `MUTATION_DETECTED` | The change produced a visible difference in client behaviour. | That the config is secure. |
| `MUTATION_NOT_DETECTED` | No profile behaved differently. | A blind spot, necessarily: it can also mean no client had PQ protection to lose, or that the gateway ignores the change (for example, nginx and group order). |
| `MUTATION_INVALID` | The mutation did not apply, or produced an unstartable config. | |
| `BASELINE_NOT_STARTABLE` | There is nothing to compare against. | |

The key metric is **hybrid-removal mutations detected, among configs whose baseline negotiated
hybrid**. Configs that never had PQ protection are excluded from that denominator on purpose.

## Regression checks in CI

Keep one known-good run, then compare each new run against it:

```bash
pq-gateway-harness run ./configs --image nginx:1.29 --mutation hybrid-removal \
    --baseline baselines/known-good
```

Exit codes: `0` no regressions, `1` a regression (or a `--fail-on` verdict), `2` the harness could
not run or the baseline was unusable. Configs are matched by manifest `id`, or by file name when
there is no manifest, so editing a config compares it with its earlier self. A regression is a worse
test outcome: hybrid or classical fallback lost, a handshake that now fails, a config that no longer
starts, a mutation that was detected and now is not, or a baseline config missing from the run. New
configs and improvements are reported and never fail the run. Image or TLS-client changes are shown
as `INFO` so you can see why results moved. Re-run against pinned image digests to avoid tag drift.

## Supported gateways and clients

- Gateways: nginx and HAProxy, from official images by default (`--image nginx:1.29`). Use
  `--image nginx=registry.example/my-nginx:tag` for your own image, or `nginx@sha256:...` to pin.
- Client profiles (all real `openssl s_client` from OpenSSL 3.5): `pq-only`, `browser-like`,
  `classical-only`, `tls12-only`, `legacy`. See [docs/architecture.md](docs/architecture.md).

## Offline-first and privacy

Gateways run with `--network none`. Test clients join the gateway's network namespace, so they also
have no route out. The harness never pulls images unless you pass `--pull`. Your configs are copied
into the local results directory and nowhere else. See [docs/privacy.md](docs/privacy.md).
The one network step is building the TLS client image once (`init`).

## Add a config

Drop a complete `.conf` (nginx) or `.cfg` (HAProxy) file into a directory and run. Configs that
include other files, upstream names or certificates need a small manifest: see
[docs/writing-configs.md](docs/writing-configs.md). Only contribute configs you wrote or that have a
clear licence.

## Add a mutation

A mutation is a class in `src/pq_gateway_harness/mutations/catalog.py` with an `apply` and,
optionally, a `detect` rule. See [docs/mutations.md](docs/mutations.md).

## Known limits

Real-world configs often fail to start for reasons unrelated to TLS (missing includes, upstream
names, modules). The harness classifies these instead of hiding them. See
[docs/known-issues.md](docs/known-issues.md) for what was measured on the official images.

## Contributing, security, roadmap

[CONTRIBUTING.md](CONTRIBUTING.md) | [SECURITY.md](SECURITY.md) | [docs/roadmap.md](docs/roadmap.md) |
[CHANGELOG.md](CHANGELOG.md)

## License

Apache-2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE). Bundled synthetic configs are CC0-1.0.
