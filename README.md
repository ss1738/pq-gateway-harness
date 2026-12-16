# PQ Gateway Harness

Reproducible compatibility and mutation testing for post-quantum TLS gateway configurations.

It starts your nginx or HAProxy config in a container with **no network**, connects to it with
deterministic TLS client profiles and real TLS handshakes (OpenSSL 3.5), and records which
key-exchange group each client actually negotiated. Then it makes
controlled changes to a copy of the config (for example, removing `X25519MLKEM768`) and checks that
the change is visible in client behaviour. Everything is saved as an evidence bundle you can re-read,
diff and share.

> **`browser-like` is a deterministic OpenSSL-based client profile. It is not a browser-compatibility
> certification and is not byte-identical to Chrome, Firefox, Safari, or any other real browser.**

Status: **v0.3, early.** nginx and HAProxy only. Local only.

## What it does not do

- It does **not** say a config is secure, and it is not a scanner or a penetration-testing tool. It
  never connects to anything except the containers it started itself. (Fetching images and building
  the client image use the network through Docker, and only when you ask: `init`, `--pull`, `make demo`.)
- It does **not** certify "quantum-proof". A passing run says what happened in one offline test.
- It does **not** test CDNs, cloud load balancers, Cloudflare Tunnel, QUIC, certificates or client
  authentication. A handshake that completes is not production safety. When you name an origin
  config, it can record the origin-leg group from that origin's log; see
  [docs/origin-leg.md](docs/origin-leg.md). That is still a local container pair, not a production path.
- It does **not** upload anything. No telemetry, no accounts. See [docs/privacy.md](docs/privacy.md).

## Mutation coverage

Each run reports how many of its controlled changes (mutations) the harness noticed, among the cases
where the change could be tested. Cases that could not be tested are shown separately as not
applicable, never as a pass or a miss. **This is a harness-quality metric, not a security score.** See
[docs/mutations.md](docs/mutations.md#mutation-coverage).

Real output for a run over the 13 synthetic configs on `nginx:1.29` and `haproxy:3.2` with every
mutation (`pq-gateway-harness run configs/synthetic --image nginx:1.29 --image haproxy:3.2 --mutation all`):

```text
MUTATION COVERAGE (harness-quality metric, not a security score)
MUTATION               DETECTED/APPLICABLE  NOT DETECTED  NOT APPLICABLE
classical-first        3/6                  3  7 (5 baseline not started, 1 not applied, 1 no pq to lose)
hybrid-removal         6/6                  0  7 (5 baseline not started, 1 not applied, 1 no pq to lose)
invalid-group          8/8                  0  5 (5 baseline not started)
no-classical-fallback  7/7                  0  6 (5 baseline not started, 1 no observable baseline)
no-tls13               7/7                  0  6 (5 baseline not started, 1 not applied)
remove-cert            8/8                  0  5 (5 baseline not started)
unsupported-directive  8/8                  0  5 (5 baseline not started)
overall: 47 detected of 50 applicable; 3 not detected; 41 not applicable (never counted as a pass or a miss).
```

**Client profiles used: `pq-only`, `browser-like` and `classical-only`.** They came from the `clients:`
list in `.pq-gateway-harness.yaml`, which `init` writes; `--client-profile` overrides it, and with no
project file the default is five profiles including `tls12-only` and `legacy`. This matters for
reading the table: the three profiles are all TLS 1.3, so on a config that only accepts TLS 1.2 no
baseline handshake completes and `no-classical-fallback` shows `no observable baseline`. Add the
`tls12-only` profile and that mutation is detected. A different profile list gives a different table.

## Key-exchange policies

`--policy web-default|fips-hybrid|cnsa-kex|cnsa-kex-allow-hybrid` checks each config's observed baseline handshake against
named key-exchange parameters, using client profiles that offer each group (`X25519MLKEM768`,
`SecP256r1MLKEM768`, `SecP384r1MLKEM1024`, `MLKEM1024`). A result reads "observed handshake matches the
key-exchange parameters of `<policy>`" or "does not match". **It is not a compliance or certification
result**: it says one generated client negotiated one group, nothing about the deployment, and the
harness never calls a config compliant.

| Policy | Client profile | Matches when the observed handshake negotiated |
|---|---|---|
| `web-default` | `browser-like` | `X25519MLKEM768` |
| `fips-hybrid` | `fips-hybrid-offer` | `SecP256r1MLKEM768` or `SecP384r1MLKEM1024` |
| `cnsa-kex` (v2) | `cnsa-kex-offer` | pure `MLKEM1024` only |
| `cnsa-kex-allow-hybrid` | `cnsa-kex-offer` | `MLKEM1024` or `SecP384r1MLKEM1024`; says which kind |

A config that lists the obsolete 0x6399 draft group first is flagged. `--fail-on policy:cnsa-kex:does-not-match` and `--baseline` turn a policy that stopped matching into a
failing exit code; `diff` flags it too. See [docs/policies.md](docs/policies.md).

## Startup failures are diagnosed

A config that does not start gets a diagnosis: category, whose problem it is (config, image packaging,
environment, TLS library), confidence, the gateway's exact error lines, the config line, and a
suggested action. See [docs/diagnostics.md](docs/diagnostics.md). Every bundle also records where it
came from (`environment.json`: harness commit and dirty state, host, Docker, image digests, build
flags, profile versions, mutation registry hash).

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
make setup        # venv, install, build the local TLS client image (needs network once)
make demo         # pulls two digest-pinned images if missing, then runs offline; exits 1 if a check fails
```

`make demo` tests one nginx and one HAProxy config with four client profiles, applies the
`hybrid-removal` mutation, and checks 23 expectations. Real output (images pinned in
[`images.lock.json`](images.lock.json)):

```text
PQ Gateway Harness demo
=======================

Client: OpenSSL 3.5.10 (deterministic client profiles, real TLS handshakes, no network)

nginx-hybrid   [nginx 1.29.8, OpenSSL 3.5.5]
  config sha256 d4b706046b3bc27d...   image nginx@sha256:1881968aff6f7cdcc...
  client profile  baseline                      after hybrid-removal
  browser-like    X25519MLKEM768 (TLSv1.3)      X25519 (TLSv1.3)
  pq-only         X25519MLKEM768 (TLSv1.3)      FAILED (alert 40)
  classical-only  X25519 (TLSv1.3)              X25519 (TLSv1.3)
  tls12-only      X25519 (TLSv1.2)              X25519 (TLSv1.2)
  mutation verdict: MUTATION_DETECTED
  mutation diff:    results/20261209T201426Z/mutations/nginx-hybrid.nginx-1881968aff6f.hybrid-removal.diff

haproxy-hybrid   [haproxy 3.2.28-4a1fa39, OpenSSL 3.5.9]
  config sha256 d1158098f1fe5799...   image haproxy@sha256:1333a4043a1ede2...
  client profile  baseline                      after hybrid-removal
  browser-like    X25519MLKEM768 (TLSv1.3)      X25519 (TLSv1.3)
  pq-only         X25519MLKEM768 (TLSv1.3)      FAILED (alert 40)
  classical-only  X25519 (TLSv1.3)              X25519 (TLSv1.3)
  tls12-only      X25519 (TLSv1.2)              X25519 (TLSv1.2)
  mutation verdict: MUTATION_DETECTED
  mutation diff:    results/20261209T201426Z/mutations/haproxy-hybrid.haproxy-1333a4043a1e.hybrid-removal.diff

Mutation coverage (harness-quality metric, not a security score):
  hybrid-removal: 2/2 applicable detected

Required checks:
  [PASS] nginx-hybrid: browser-like negotiates hybrid
  [PASS] nginx-hybrid: pq-only negotiates hybrid
  [PASS] nginx-hybrid: classical-only keeps a classical handshake
  [PASS] nginx-hybrid: mutation applied and was detected
  [PASS] nginx-hybrid: browser-like falls back to classical after mutation
  [PASS] nginx-hybrid: pq-only no longer connects after mutation
  [PASS] nginx-hybrid: tls12-only handshake is recorded as a TLS 1.2 result
  [PASS] nginx-hybrid: every client offer was verified in the ClientHello
  [PASS] nginx-hybrid: classical-only unaffected by mutation
  [PASS] nginx-hybrid: observed handshake matches the key-exchange parameters of web-default
  [PASS] nginx-hybrid: hybrid-removal flips web-default to DOES_NOT_MATCH and the baseline gate flags it
  [PASS] haproxy-hybrid: browser-like negotiates hybrid
  [PASS] haproxy-hybrid: pq-only negotiates hybrid
  [PASS] haproxy-hybrid: classical-only keeps a classical handshake
  [PASS] haproxy-hybrid: mutation applied and was detected
  [PASS] haproxy-hybrid: browser-like falls back to classical after mutation
  [PASS] haproxy-hybrid: pq-only no longer connects after mutation
  [PASS] haproxy-hybrid: tls12-only handshake is recorded as a TLS 1.2 result
  [PASS] haproxy-hybrid: every client offer was verified in the ClientHello
  [PASS] haproxy-hybrid: classical-only unaffected by mutation
  [PASS] haproxy-hybrid: observed handshake matches the key-exchange parameters of web-default
  [PASS] haproxy-hybrid: hybrid-removal flips web-default to DOES_NOT_MATCH and the baseline gate flags it
  [PASS] coverage: hybrid-removal counts only configs whose baseline negotiated hybrid

RESULT: all 23 checks passed

What this shows: with the config as written, a browser-like client got a hybrid post-quantum
group; after the hybrid-removal edit it did not, and the harness noticed. A classical-only
client connected either way, so removing the hybrid group did not break old clients. The
TLS 1.2-only client completed TLS 1.2 with a classical group: hybrid groups do not exist there.
Each profile's offer was checked against the ClientHello that was actually sent.
What this does not show: that either config is secure, that real browsers, CDNs or upstream
hops behave the same, or anything about certificates or authentication.

Evidence bundle (raw transcripts, configs, diffs, manifest): results/20261209T201426Z
Read: results/20261209T201426Z/summary.md
```

For a broader run over all 13 synthetic configs, including deliberately broken ones, use `make run-demo`.
`make run-origin` starts the synthetic hybrid-edge plus named-origin cases; the origin-leg group is
read from the origin log. See [docs/origin-leg.md](docs/origin-leg.md).

Your own configs:

```bash
pq-gateway-harness validate ./my-configs                  # static checks, starts nothing
pq-gateway-harness run ./my-configs --image nginx:1.29 --image haproxy:3.2 \
    --mutation hybrid-removal --output results/
pq-gateway-harness report results/<run-id> --markdown report.md
pq-gateway-harness diff results/<run-a> results/<run-b>   # what changed between two runs
pq-gateway-harness run ./my-configs --baseline results/<known-good-run>   # exit 1 if anything got worse
pq-gateway-harness run configs/origin --image nginx:1.29 --image haproxy:3.2   # origin-leg TLS
pq-gateway-harness run ./my-configs --policy web-default   # judge the observed handshake against a named policy
pq-gateway-harness verify results/<run-id>                # check the bundle is internally consistent
pq-gateway-harness redact results/<run-id>                # best-effort copy for sharing
pq-gateway-harness diagnose --image haproxy:2.8           # measure image facts (paths, directives, ML-KEM)
```

Commands: `init`, `validate`, `run`, `demo`, `profiles`, `policies`, `report`, `diff`, `verify`, `redact`, `diagnose`.

## Interpreting results

**A passing run is not a security certification.** Read each verdict literally:

| Verdict | What it means | What it does not mean |
|---|---|---|
| `CONFIG_VALIDATION_ERROR` | The gateway's own syntax check (or a pre-check) rejected the config. The root-cause category is recorded. | That the config is wrong in production; it may just need files the test did not have. |
| `CONFIG_START_FAILED` | The check passed but the process did not run or never listened. | |
| `PQ_HYBRID_NEGOTIATED` | At least one test client completed a handshake using a hybrid group. | That real clients, CDNs or upstream hops do. |
| `PQ_HYBRID_NOT_NEGOTIATED` | The config started on a PQ-capable image but no client got hybrid. | That this is a bug; it may be intended. |
| `IMAGE_CAPABILITY_MISSING` | A probe showed this image cannot negotiate X25519MLKEM768 at all. | That the config is at fault. |
| `CLASSICAL_FALLBACK_PRESERVED` | The classical-only client completed a handshake. | That every legacy client will. |
| `CLASSICAL_FALLBACK_NOT_PRESERVED` | The classical-only client reached the gateway and its handshake failed. | |
| `CLASSICAL_FALLBACK_NOT_TESTED` | The client matrix has no classical-only profile, or that client never reached the gateway. | That fallback works or fails; it was not observed. |
| `MUTATION_DETECTED` | The change produced a visible difference in client behaviour. | That the config is secure. |
| `MUTATION_NOT_DETECTED` | No profile behaved differently. | A blind spot, necessarily: it can also mean no client had PQ protection to lose, or that the gateway ignores the change (for example, nginx and group order). |
| `MUTATION_INVALID` | The mutation did not apply, or produced an unstartable config. | |
| `BASELINE_NOT_STARTABLE` | There is nothing to compare against. | |
| `ORIGIN_LEG_NOT_HYBRID` | An origin was named and its log reported a classical group. | That the client leg failed. The client handshake can still be hybrid. |
| `CLIENT_HYBRID_ORIGIN_NOT_HYBRID` | The client handshake was hybrid and the origin log reported a classical group. | That a CDN, Cloudflare Tunnel or production origin did the same. |

The key metric is **hybrid-removal mutations detected, among configs whose baseline negotiated
hybrid**. Configs that never had PQ protection are excluded from that denominator on purpose.

## Judging a saved run: `pqgh gate`

`pqgh gate` reads a bundle that already exists, starts no container, and sets an exit code a CI job can act on.
`pqgh` is a short name for `pq-gateway-harness`.

```bash
pq-gateway-harness run ./configs --image nginx:1.29 --policy cnsa-kex
pqgh gate results/<run-id> --policy cnsa-kex
```

| Exit | Meaning |
|---|---|
| `0` | every target's observed handshake matches the policy |
| `1` | an observed handshake does not match |
| `2` | evidence is missing or invalid, so the gate cannot decide (unverified ClientHello, profile not run, unknown policy, bundle older than schema 1.3, unreadable manifest) |

Missing evidence never exits `0`, and `2` outranks `1`. Add `--format sarif --output gate.sarif --config-root configs` for a SARIF 2.1.0
file (`pqgh report <run> --format sarif` does the same for config findings). Every SARIF result needs a repository
location; without one the command exits `2` and writes nothing. See [docs/policies.md](docs/policies.md). A GitHub Action wraps the gate: [docs/github-action.md](docs/github-action.md)
(on 2026-12-10 GitHub accepted a CI upload and the alerts API listed the results; the Security tab and alert closing
were not checked).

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
- Client profiles are declarative YAML files, deterministic, and generated from a declared offer:
  `browser-like`, `pq-only`, `classical-only`, `tls12-only`, `legacy`. Each completes a real TLS
  handshake with `openssl s_client` (OpenSSL 3.5), and the harness checks the ClientHello that was
  actually sent against the declaration. They are not recordings of real clients' ClientHello bytes;
  replaying recorded ClientHellos is on the [roadmap](docs/roadmap.md). Add your own without code
  changes: see [docs/client-profiles.md](docs/client-profiles.md).
- Only nginx 1.29 and HAProxy 3.2 are tested in full, with one client (OpenSSL 3.5.10). The other versions
  and what was run on each are in [docs/supported-versions.md](docs/supported-versions.md).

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

## Limits of loopback

Every handshake this harness runs goes from a client container to a gateway container on one Docker host, on a
private network with no route out. There is no NAT, no firewall, no load balancer, no CDN, and no path MTU
smaller than the bridge. The measured network experiments (`docs/experiments/05` to `08`) say what that does and
does not tell you:

- **Middleboxes: not covered.** In experiment 5, a ClientHello of 1,480 bytes split into 2 or 3 TCP segments
  completed 108 of 108 times on nginx 1.29.8 and HAProxy 3.2.28. The only failures came from a test proxy I wrote
  that drops everything after the first segment, so that run shows the harness can be pointed at such a path, not
  that a real middlebox behaves this way. The harness itself was never run through any middlebox, so it does
  not claim to catch a middlebox that drops or fails to reassemble a large ClientHello.
- **What it does record.** `client_hello_bytes` per profile (experiment 7: 260 to 4,406 bytes across five
  profiles) and the key shares offered. That is arithmetic on a measured size, not a prediction of any path.
- **Reload and restart: not run by `pqgh run`.** Experiments 6 and 8 restarted and reloaded gateways by hand.
  With `--check-ticket-keys` (off by default), a config that names no ticket key gets a `POSSIBLE`, low-confidence
  note, because a restart made both pinned images reject a saved session. That is a resumption-performance note,
  not a post-quantum regression: the negotiated group was unaffected in every case. The run itself does not
  restart anything.
- **Two browser captures.** Comparing profiles with a real ClientHello rests on Chrome 159 (experiments 7 and 9) and
  Firefox 162 (experiment 9), both headless on one machine. Safari and other versions were not captured.
- **Versions.** Results are for the pinned images and client in the experiment write-ups.

## How this differs from related tools

Read on 2026-12-10 from each project's own files (some only in part), not run. What each tool does is therefore INFERRED from its
documentation; the search counts below are MEASURED. These tools answer different questions, so this is a map and
not a ranking. Details, files read and files not read: [docs/related-tools.md](docs/related-tools.md).

| Tool | What it checks | What it does not check | License | Source URL read |
|---|---|---|---|---|
| This project | Offline tests of nginx and HAProxy configs started on pinned images with no network: negotiated group per client profile, HelloRetryRequest, a hybrid-removal mutation, a gate over the saved bundle, SARIF. | Live hosts, certificates, source code, real traffic, CDNs, QUIC. | Apache-2.0 | this repository |
| PQ-TLS 0.10.0 (PelagionRobotics) | Source scan of Python, Java and Kotlin services; a certificate-verified probe of a deployed endpoint; a pytest fixture for an application's own client; nginx config fingerprint and runtime drift checks; hybrid vs classical request counts from nginx logs; SARIF and CycloneDX output. | Its own limits page says counts are request records at one terminator, CI does not run its nginx checks, and code-scanning upload is unverified. No HAProxy mention in the files read. | MIT | https://github.com/PelagionRobotics/pelagion-quantum-handshake |
| QuantumHello (singe) | A host's TLS 1.3 ML-KEM hybrid support (X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024), a readiness grade, certificate key and chain signature algorithms, through a web page, an API and a CLI flag. | The exact handshake signature scheme (its README says it is deferred). Server config files are not mentioned. | No license file found | https://github.com/singe/QuantumHello |
| QuantaSeek (Mehrn0ush) | A real rustls handshake against a live endpoint; with `--probe`, per-group acceptance, preference, HelloRetryRequest, downgrade and ClientHello size and segmentation tolerance; a rule catalogue and a NIST IR 8547 policy pack. | Per its README: TLS 1.3 only probes, no QUIC, no ALPN offer, no resumption or OCSP observation. Server config files are not mentioned. | Apache-2.0 | https://github.com/Mehrn0ush/QuantaSeek |
| Cloudflare Automatic Key Exchange and the Radar check | A hosted service. Cloudflare scans origins with single-group handshakes to pick the first key share for its connections to them; a Radar tool tests a hostname or IP for post-quantum key exchange and some failure causes. | Only Cloudflare-to-origin connections, and only where the origin negotiates TLS 1.3 (its docs page). A Cloudflare-proxied hostname tests Cloudflare, not the origin (its blog). The Radar page itself returned 403 and was NOT OPENED. | Hosted service, not applicable | https://blog.cloudflare.com/automatic-key-exchange-for-origins/ and https://developers.cloudflare.com/ssl/origin-configuration/automatic-key-exchange/ |

**What this project does not do that those tools do:**

- **Live traffic counts.** PQ-TLS counts hybrid and classical requests at an nginx terminator, and Cloudflare exposes
  the negotiated group per request in its logs (https://blog.cloudflare.com/post-quantum-visibility/). This project
  sees only the connections it makes to its own containers.
- **Source scanning.** PQ-TLS reads source code for routes and HTTP clients. This project reads config files only.
- **Hosted and live checks.** QuantumHello, QuantaSeek, PQ-TLS and Radar connect to a host you name. This project
  never connects to anything it did not start.
- **Certificates and signatures.** QuantumHello and QuantaSeek report certificate and signature algorithms. This
  project does not look at certificates.
- **Probing a live server group by group.** QuantaSeek does this against real endpoints; this project's
  ClientHello-size and segmentation work (experiments 5 and 7) ran against its own loopback gateways.
- **Drift monitoring over time.** PQ-TLS compares a running listener with an approved baseline on a schedule.

**What I did not find elsewhere, and what that rests on.** In the files I read or searched for the four tools, none describes
copying a gateway config, applying a controlled change such as removing the hybrid group, and re-testing it.
Searched: the words `mutat`, `haproxy`, `ssl_ecdh_curve` and `ssl-default-bind` in 13 PQ-TLS files, the QuantumHello
README, 3 QuantaSeek files and the Cloudflare pages (0 hits each), and the path lists of the three GitHub repositories
(1,005, 50 and 69 paths; 0 containing `haproxy` or `mutat`). This says nothing about files I did not open, such as
source code, other docs pages and translated editions.

## Known limits

Real-world configs often fail to start for reasons unrelated to TLS (missing includes, upstream
names, modules). The harness classifies these instead of hiding them. See
[docs/known-issues.md](docs/known-issues.md) for what was measured on the official images.

## Contributing, security, roadmap

[CONTRIBUTING.md](CONTRIBUTING.md) | [SECURITY.md](SECURITY.md) | [docs/roadmap.md](docs/roadmap.md) |
[CHANGELOG.md](CHANGELOG.md) | [docs/schema-policy.md](docs/schema-policy.md) | [docs/releasing.md](docs/releasing.md) |
[docs/claims.md](docs/claims.md) | [docs/experiments/](docs/experiments/README.md)

## License

Apache-2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE). Bundled synthetic configs are CC0-1.0.
