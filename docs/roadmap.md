# Roadmap

Public, and subject to change. Items move up when someone needs them and tells us why.

## v0.2 (tagged `v0.2.0`, 2026-12-10)

Evidence quality. Done:

- Declarative client profiles with per-handshake evidence and ClientHello verification.
- `run --baseline` regression checks; digest-pinned `make demo` (23 checks) and CI.
- Startup-failure diagnostics with owner and confidence, backed by measured official-image facts.
- Bundle provenance (`environment.json`).
- Mutation coverage, with explicit not-applicable reasons, shadow detection and `coverage_state` in the manifest.
- `verify`: re-reads a bundle and checks schemas, hashes, referenced files and manifest/coverage agreement.

## v0.3 (prepared 2026-12-10, not tagged)

- Done (step 1, local): one-group client profiles for the four hybrid groups, measured on the client
  image; named key-exchange policies (`web-default`, `fips-hybrid`, `cnsa-kex`) with the observed-handshake
  wording; obsolete 0x6399 flag; schema 1.3. See [policies.md](policies.md).
- Done (step 2, local): policy gate in `run --baseline`, `diff` and `--fail-on policy:<id>:<state>`.
- Done (local): the `gate` command, SARIF output, a composite GitHub Action (its test workflow has since run on GitHub and succeeded; the Security tab page
  and alert closing are unverified, C298), experiments 1 to 9
  including a 15-config corpus study and Chrome and Firefox ClientHello captures, a fresh-clone check script. See
  [release-notes-v0.3.0.md](release-notes-v0.3.0.md).

## Later in v0.3

- A packet capture per probe (a `pcap` of the ClientHello and ServerHello) alongside the transcript.
- More failure classes seen in real configs; a larger regression corpus for the classifier.
- Shadow detection through `include`d files (today only the text given is checked).
- A `--image` lock file that records and later enforces digests for user images (the demo's images are already pinned).
- `redact` improvements.
- Mutation-coverage trends across runs (today `diff` compares two).

## Later: recorded ClientHello replay

A second client-profile source, `recorded-clienthello`, that replays captured ClientHello bytes from
real clients (browsers, SDKs) against the gateway. v0.1/v0.2 profiles are `generated-profile` only:
a declared offer turned into a ClientHello by OpenSSL. Replay needs a raw-socket sender and a
ServerHello parser that does not depend on OpenSSL, and is not implemented. It will be added as a
separate, clearly labelled source, never mixed with generated profiles in one verdict. An experiment script
(`tools/replay_hello.py`, experiment 9) already sends recorded hellos and reports the server's first message; it is
not part of the harness and completes no handshake.

## Origin-leg TLS (in the tree, 0.3.0 not tagged)

Done locally: when a manifest or `--origin-config` names an origin, the harness starts that origin
offline, joins the edge to its network namespace, sends a request through the edge, and records the
origin-leg group from the origin log. A missing log group is `ORIGIN_LEG_NOT_OBSERVED`. See
[origin-leg.md](origin-leg.md).

## Later: topology

- Other TLS clients (Go `crypto/tls`, Java, a recorded browser ClientHello) for client-library effects.
- Other TLS backends in images (AWS-LC, BoringSSL builds) with their own group naming.

## Not planned

A web UI, a hosted service, scanning other people's systems, a "score", or any claim that a config
is secure. Envoy, F5 and other gateways are out of scope until the first two are solid.
