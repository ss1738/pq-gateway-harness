# Roadmap

Public, and subject to change. Items move up when someone needs them and tells us why.

## v0.1 (this release)

nginx and HAProxy; five client profiles from OpenSSL 3.5; seven mutations; evidence bundle with JSON
Schema; `validate`, `run`, `report`, `diff`, `redact`, `diagnose`; synthetic configs; CI.

## Next (v0.2): evidence quality

- Digest pinning workflow: `--image` lock file that records and later enforces digests.
- A packet capture per probe (a `pcap` of the ClientHello and ServerHello) alongside the transcript.
- More failure classes seen in real configs; a corpus of regression tests for the classifier.
- `run --baseline <run-dir>`: compare to the last known-good run and exit non-zero on regressions.
- `redact` improvements, and a `verify` command that re-reads a bundle and checks hashes.

## Later: topology

- A reverse-proxy path: gateway in front of a real upstream container, to test origin-leg TLS.
- Other TLS clients (Go `crypto/tls`, Java, a recorded browser ClientHello) for client-library effects.
- Other TLS backends in images (AWS-LC, BoringSSL builds) with their own group naming.

## Not planned

A web UI, a hosted service, scanning other people's systems, a "score", or any claim that a config
is secure. Envoy, F5 and other gateways are out of scope until the first two are solid.
