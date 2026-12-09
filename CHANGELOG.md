# Changelog

Format: [Keep a Changelog](https://keepachangelog.com/). Versioning: [SemVer](https://semver.org/).

## [0.1.0] - unreleased

### Changed
- Verdict `NO_PQ_CAPABILITY_IN_IMAGE` renamed `IMAGE_CAPABILITY_MISSING`.
- Public wording: clients are "deterministic TLS client profiles and real TLS handshakes"; recorded-ClientHello replay is not implemented and is a roadmap item.

### Added
- Verdict `CLASSICAL_FALLBACK_NOT_TESTED`; classical fallback is now judged on the `classical-only` profile alone.
- Mutation aliases `pq-group-reorder`, `fallback-removal`, `tls13-removal`.
- nginx and HAProxy support, with images selectable by tag or digest.
- Offline execution: gateways run with `--network none`; real `openssl s_client` clients join their network namespace.
- Client profiles `pq-only`, `browser-like`, `classical-only`, `tls12-only`, `legacy`.
- Per-image PQ capability probe, TLS library detection, image digests recorded.
- Seven mutations, including `hybrid-removal` with a strict detection rule.
- Startup-failure classifier with 21 root-cause categories.
- Evidence bundle (`manifest.json` with JSON Schema, `summary.md`, transcripts, logs, diffs).
- Commands `init`, `validate`, `run`, `report`, `diff`, `redact`, `diagnose`.
- `make demo` / `pq-gateway-harness demo`: digest-pinned (`images.lock.json`) two-config demo with 14 hard checks; exits 1 on failure and says so plainly when an image cannot do hybrid.
- `run --baseline <run>`: compare against an earlier run and exit 1 on regressions (exit 2 for an unusable baseline).
- Twelve synthetic CC0 configs; unit tests and Docker integration tests; CI.
