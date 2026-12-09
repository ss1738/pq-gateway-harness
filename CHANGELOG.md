# Changelog

Format: [Keep a Changelog](https://keepachangelog.com/). Versioning: [SemVer](https://semver.org/).

## [0.1.0] - unreleased

### Changed
- Images are resolved with `docker inspect --type image`; `docker image inspect` failed on short names on Docker Desktop 4.45.
- Verdict `NO_PQ_CAPABILITY_IN_IMAGE` renamed `IMAGE_CAPABILITY_MISSING`.
- Public wording: clients are "deterministic TLS client profiles and real TLS handshakes"; recorded-ClientHello replay is not implemented and is a roadmap item.

### Changed (summary.md)
- The coverage section of `summary.md` groups changed profiles by config (one small table per config) and lists only profiles whose outcome changed.

### Changed (diff)
- `diff` collapses coverage cells present in only one run into one summary line per side; `--verbose` lists each cell.

### Changed (coverage)
- `classical-first` that was not detected on a baseline that negotiated no hybrid is now `NOT_APPLICABLE` / `NO_PQ_TO_LOSE`. A baseline that did negotiate hybrid stays `NOT_DETECTED`.
- New reason `NO_OBSERVABLE_BASELINE`: a non-breaking mutation that was not detected, where no client profile completed a baseline handshake. Measured to be a visibility gap, not a no-op: the mutation is detected once a `tls12-only` client is added.
- known-issues: measured nginx-vs-HAProxy `classical-first` difference.

### Fixed (mutations)
- `invalid-group` now edits every existing group list. Previously, a config with a `server`-level list and no PQ group got an `http`-level insert that the server list overrode, and the cell was a false `NOT_DETECTED`.
- Mutations find directives anywhere on a line, not only at the start, so single-line `server { ... }` blocks are covered.
- `no-tls13` on HAProxy rewrites an existing `ssl-max-ver` instead of skipping the bind line.
- New coverage reason `SHADOWED` (`MUTATION_INVALID` with a `shadowed` field) when another setting such as nginx `ssl_conf_command Groups` overrides the change and no effect was seen.
- CI prints test names and skip reasons (`pytest -v -rs`).

### Added (coverage)
- Mutation coverage report: `coverage.json` (schema-validated), a table in `summary.md`, a terminal block, `report` support and coverage changes in `diff`. Per mutation: applicable, detected, not detected, and not applicable with a reason (`NOT_APPLIED`, `NO_PQ_TO_LOSE`, `BASELINE_NOT_STARTED`, `MUTATED_NOT_STARTED`). Not applicable is never a pass or a miss. Labelled a harness-quality metric, not a security score.
- `make demo` has a 19th check: the `hybrid-removal` coverage denominator contains only configs whose baseline negotiated hybrid.

### Breaking
- **`diagnose` JSON output changed shape.** It is now an object `{schema_version, knowledge_version, tool, measured_utc, images: [...]}` instead of a bare list, and each image's `directives` list is now the `keywords` mapping (`{keyword: {accepted, exit_code, evidence}}`). Flags, exit codes and `--output` are unchanged. Scripts that read the old list must read `images` instead.

### Changed (diagnose)
- `diagnose` and `tools/record_official_image_facts.py` share one implementation (`knowledge/measure.py`) and write the same versioned facts document. `diagnose` flags, exit codes, `--output` and JSON printing are unchanged, but its output is now an object `{schema_version, knowledge_version, tool, measured_utc, images: [...]}` instead of a bare list, and each image's `directives` list is now the `keywords` mapping.
- Official images are recognised by digest (recorded in `official_images.json`), not by name. A name match with a different digest is flagged and not used as a comparison baseline.
- `pattern_category` is the canonical diagnosis category; `category` is documented as a derived alias.

### Added
- Startup-failure diagnostics: category, owner (CONFIG, PACKAGING_DIVERGENCE, ENVIRONMENT, TLS_LIBRARY, UNKNOWN), confidence, exact error lines, config location, verified conditions and official-image comparison, stored in `diagnostics/`, the manifest, `summary.md` and terminal output. A LOW-confidence diagnosis never adds a verdict.
- Versioned official-image knowledge (`knowledge/official_images.json`) and `tools/record_official_image_facts.py`.
- `environment.json` and manifest `environment`: harness commit, dirty state and diff hash, host, Docker, image digests and build flags, profile versions, mutation registry hash. Manifest schema 1.1 (1.0 still validates).
- README warning that `browser-like` is not a browser-compatibility certification.
- Declarative, versioned client profiles (YAML, schema version 1) with strict validation; `profiles` command and `--profiles-dir`; five built-in profiles. `browser-like` and `classical-only` are now TLS 1.3 only and `tls12-only` offers `X25519`, `P-256`, as specified.
- Per-handshake evidence: the exact offer, the ClientHello actually sent (`offer_verified`), the server-selected group, an explanation and `supports`; written to `handshakes/` and the manifest.
- `nginx-tls13-only` synthetic config, which refuses a `tls12-only` client (alert 70); demo now covers four profiles with 18 checks.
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
- Thirteen synthetic CC0 configs; unit tests and Docker integration tests; CI.
