# Experiments

Each experiment has one file: the hypothesis, the setup, the raw output (saved under `evidence/`), a
result labelled **MEASURED** or **FALSIFIED**, and the limits. A result is only recorded if it was run.
Everything was run on 2026-12-10 on one arm64 Docker Desktop host (28.3.3) with
`python3 tools/run_experiments.py exp1|exp2|exp3|exp4`; the driver is part of the repository.

| File | Question | Result |
|---|---|---|
| [01-cve-2026-2673.md](01-cve-2026-2673.md) | Does a `DEFAULT` group list on OpenSSL below 3.5.6 stop the server asking for the hybrid group? | MEASURED on upstream 3.5.5; **FALSIFIED** on the pinned nginx image |
| [02-hrr-default-config.md](02-hrr-default-config.md) | On a default config, does the server issue a HelloRetryRequest and finish hybrid? | MEASURED: yes, on all four servers |
| [03-resumption.md](03-resumption.md) | What does a resumed hybrid session report? | MEASURED, nginx and HAProxy |
| [04-edge-hybrid-origin-classical.md](04-edge-hybrid-origin-classical.md) | What is negotiated on each leg of a hybrid edge in front of a classical origin? | MEASURED, nginx and HAProxy edges |
| [05-split-clienthello.md](05-split-clienthello.md) | Do the gateways complete a handshake when the hybrid ClientHello arrives in 2 or 3 TCP segments? | MEASURED: yes, both, on loopback; the harness was not run through a middlebox |
| [06-reload-under-load.md](06-reload-under-load.md) | After a group-list change and a graceful reload under load, which group do new connections get? | MEASURED: the new one, no failed connection; nginx overlaps ~90 ms, HAProxy switches cleanly |
| [07-clienthello-size.md](07-clienthello-size.md) | How big is the hello with 1, 2 and 4 key shares, and does `browser-like` resemble a real browser? | MEASURED; matches one Chrome capture's groups and key shares, 511 bytes smaller |
| [08-restart-and-ticket-rotation.md](08-restart-and-ticket-rotation.md) | Does a hybrid session resume after a restart or reload, and after ticket-key rotation? | MEASURED: only with explicit ticket keys (and one nginx shared-cache reload) |
| [09-corpus.md](09-corpus.md) | Of a fixed small set of public nginx and HAProxy configs, how many keep X25519MLKEM768? | MEASURED on 15 configs (not representative): 11 keep, 2 TLS 1.2 only, 0 drop, 2 fail to start; Chrome 159 and Firefox 162 ClientHellos captured separately |
| [gate-check-demo-and-hybrid-removal.md](gate-check-demo-and-hybrid-removal.md) | Does `pqgh gate` pass the demo bundle and fail a config with the hybrid group removed? | MEASURED: `web-default` 4 of 4 configs separated; other policies exit 2 on the demo bundle |

## What was recorded before the experiments

The exact OpenSSL linked into each pinned image, and whether it is below 3.5.6, the first upstream version
that fixes CVE-2026-2673. Raw output: [evidence/image-openssl-versions.txt](evidence/image-openssl-versions.txt).

| Image (digest in `images.lock.json`) | Gateway | OpenSSL linked | Package | Below 3.5.6? |
|---|---|---|---|---|
| `nginx@sha256:1881968aff6f...` | nginx 1.29.8 | 3.5.5 (`nginx -V` says "built with OpenSSL 3.5.5 27 Jan 2026"; `ldd` shows a dynamic `libssl.so.3`) | Debian `libssl3t64 3.5.5-1~deb13u2` | **Yes**, by upstream version |
| `haproxy@sha256:1333a4043a1e...` | HAProxy 3.2.28 | 3.5.9 (`haproxy -vv`, built with and running on) | Debian `libssl3t64 3.5.9-1~deb13u1` | No |
| `pqgh-client:0.1` (the client for every experiment) | none | 3.5.10 | `openssl` from Debian trixie | No |
| `pqexp-openssl:3.5.5-upstream` and `:3.5.6-upstream`, built for these experiments from the upstream tarballs ([Dockerfile](build/Dockerfile.openssl-source)) | `openssl s_server` | 3.5.5 and 3.5.6 | none (source builds, SHA-256 checked) | 3.5.5 yes, 3.5.6 no |

Two sources say the nginx image's library may already be fixed although its version is below 3.5.6:

- The Debian security tracker (saved as [evidence/debian-tracker-CVE-2026-2673.html](evidence/debian-tracker-CVE-2026-2673.html))
  lists CVE-2026-2673 for trixie with fixed version `3.5.5-1~deb13u2`, which is the package version in the
  nginx image. This is Debian's statement; I did not inspect the patch.
- Experiment 1 measured the behaviour directly. The nginx image does not show the symptom.

The advisory (OpenSSL, 13 March 2026, severity Low) is saved as
[evidence/cve-2026-2673-advisory.txt](evidence/cve-2026-2673-advisory.txt). It says affected versions are
3.5.0 up to 3.5.6 (fixed in 3.5.6) and 3.6.0 up to 3.6.2 (fixed in 3.6.2), and that the problem is a
`DEFAULT` keyword in a TLS 1.3 server's group list losing its tuple structure.

## The client

A profile has always been able to say which groups it supports and which of them get a key share
(`key_shares`, sent as a `*` prefix in `-groups`), so no new field was needed for key-share prediction.
Two profiles are used:

- `hybrid-deferred`: supports `X25519MLKEM768` and `X25519`, sends a key share for `X25519` only.
  The command line is `-groups 'X25519MLKEM768:*X25519'`.
- `hybrid-eager`: the same groups, with key shares for both. The command line is
  `-groups '*X25519MLKEM768:*X25519'`.

In every probe the first ClientHello was parsed from the `-trace` output and compared with the profile's
declared groups and key shares; `offer_verified` is true for every row in every `results.json`.

## Changes to the harness these experiments needed

- The trace parser had no notion of a HelloRetryRequest and read the first "ServerHello" as the server's
  choice. It now recognises a HelloRetryRequest by its RFC 8446 random (`CF21AD74...339C`, the SHA-256 of
  "HelloRetryRequest", which `s_client -trace` prints under the name ServerHello) and reads the final
  ServerHello separately. Tests: `tests/unit/test_parse.py`, using a real trace from nginx.
- `hybrid-deferred` is a built-in profile (not in the default matrix).
- Experiment 1 is `MEASURED` on upstream builds, so a harness check was added; see
  [01-cve-2026-2673.md](01-cve-2026-2673.md#the-harness-check).

## Common limits

- One client (OpenSSL 3.5.10), one host, one image build per gateway, a throwaway self-signed certificate
  and no certificate verification.
- Each probe was run once, except Experiment 1, which was run twice with identical outcomes
  ([evidence/exp1/repeat-check.txt](evidence/exp1/repeat-check.txt)).
- `-trace` output is OpenSSL's own rendering of the records.
