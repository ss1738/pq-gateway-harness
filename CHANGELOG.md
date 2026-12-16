# Changelog

Format: [Keep a Changelog](https://keepachangelog.com/). Versioning: [SemVer](https://semver.org/).

## [Unreleased]

### Added
- **Origin-leg TLS.** A manifest `origin:` block or `run --origin-config` starts a named origin
  offline, joins the edge to its network namespace, and records the origin-leg group from the origin
  log. New verdicts: `ORIGIN_START_FAILED`, `ORIGIN_LEG_HYBRID`, `ORIGIN_LEG_NOT_HYBRID`,
  `ORIGIN_LEG_NOT_OBSERVED`, `CLIENT_HYBRID_ORIGIN_NOT_HYBRID`. Manifest schema `1.6`. See
  [docs/origin-leg.md](docs/origin-leg.md).

### Fixed
- `report` now refuses a bundle whose schema version is not one this harness reads (exit 2), instead of
  rendering it as if every field were understood.

## [0.3.0] - 2026-12-10 (prepared; not tagged, no GitHub release)

### Added
- **Experiments 5 to 9** (`docs/experiments/`): ClientHello split across TCP segments, group-list change and
  reload under load, ClientHello size with 1, 2 and 4 key shares plus one Chrome capture, restart and ticket-key
  rotation, and a corpus study of 15 public nginx and HAProxy configs (selection method written before the run;
  11 keep `X25519MLKEM768`, 2 are TLS 1.2 only, 0 drop it, 2 do not start; not representative) with Chrome 159 and
  Firefox 162 ClientHello captures and a replay of the captured hellos as a separate verdict source. The corpus
  is `corpus/`; link-only records hold a URL and a hash, not source text.
- `tools/fresh_clone_check.sh`: clones into a temporary directory, follows the README quickstart, gates the demo
  bundle and prints timings and tool versions. Passed once on one machine; a second machine is unverified.
- README sections "Limits of loopback" and "How this differs from related tools" (`docs/related-tools.md`).
- `docs/release-notes-v0.3.0.md`.
- **Ticket-key finding** `TICKET_KEYS_NOT_PERSISTENT`, opt-in with `--check-ticket-keys` (POSSIBLE, low confidence,
  SARIF rule `PQGH103`, note): a config that terminates TLS and names no session ticket key. A resumption-performance
  note; the negotiated group is unaffected. Backed by experiment 8 (a restart made nginx 1.29.8 and
  HAProxy 3.2.28 reject a saved hybrid session, 3 of 3 each). The run itself does not restart the gateway.
- `client_hello_bytes` on each handshake observation (first ClientHello on the wire; experiment 7). Manifest
  schema `1.5`.
- **Composite GitHub Action** (`action.yml`, `scripts/action-gate.sh`), an action test workflow and
  `docs/github-action.md`. Run on GitHub on 2026-12-10: the upload was accepted and the alerts API listed 2 results; the Security tab and alert
  closing were not checked (`docs/evidence/action-run/`).
- **SARIF 2.1.0 output** for `gate` and `report` (`--format sarif`), rule ids `PQGH001`, `PQGH002`, `PQGH101`,
  `PQGH102`, validated in the tests against the vendored official schema. Each result has one repo-relative
  location (`--config-root`, bundle copy, or `--location-uri`; none means exit 2, nothing written) and a
  run-independent `primaryLocationLineHash`.
- **`gate` command** (also installed as `pqgh`): judges a saved bundle against named policies with exit
  codes 0 pass, 1 policy mismatch, 2 evidence missing or invalid (`docs/policies.md`).
- **Experiments** (`docs/experiments/`, `tools/run_experiments.py`): CVE-2026-2673 and the `DEFAULT` keyword,
  the HelloRetryRequest path, resumption, and a hybrid edge in front of a classical origin, each with raw
  output. The symptom reproduces on an unpatched upstream OpenSSL 3.5.5 and not on 3.5.6; the pinned nginx
  image (Debian 3.5.5-1~deb13u2) does not show it (`docs/known-issues.md` section 8).
- **Config finding `DEFAULT_KEYWORD_IN_GROUP_LIST`**: a group list using `DEFAULT` on an image whose reported
  OpenSSL is 3.5.0 to 3.5.5 or 3.6.0 to 3.6.1. `POSSIBLE` (low confidence) by default, `OBSERVED` or
  `NOT_EXHIBITED` (medium) when a `hybrid-deferred` handshake was run. Manifest schema `1.4`
  (`results[].config_findings`, optional); older bundles load unchanged.
- Built-in client profile `hybrid-deferred` (not in the default matrix).
- HelloRetryRequest detection: handshake observations carry `hello_retry_request` and `hrr_selected_group`.
- **Group matrix**: client profiles `kex-x25519mlkem768`, `kex-secp256r1mlkem768`,
  `kex-secp384r1mlkem1024` and `kex-mlkem1024`, one per hybrid group, each with a key share and checked
  against the ClientHello that was sent. Measured on the shipped client image (OpenSSL 3.5.10): all four
  are listed, offered, and served by nginx 1.29 and HAProxy 3.2 (`docs/known-issues.md` section 7). The
  `openssl list -tls-groups` output is recorded there; nothing assumes which OpenSSL release added which group.
- **Named key-exchange policies** (`--policy`, `policies` command, `docs/policies.md`): `web-default`,
  `fips-hybrid`, `cnsa-kex`, as declarative YAML (`--policies-dir`, `policies:` / `policy_dirs:` in the project
  file). Evaluated against observed baseline handshakes only. Wording: "observed handshake matches the
  key-exchange parameters of <policy>"; never compliant or certified. A 768-class result fails `cnsa-kex` and `cnsa-kex-allow-hybrid`.
  Client profiles `fips-hybrid-offer` and `cnsa-kex-offer` support them; a policy's profile is added to the
  run if missing.
- `cnsa-kex` is strict (version 2): it matches only a pure `MLKEM1024` exchange. `cnsa-kex-allow-hybrid` (version 1)
  also accepts `SecP384r1MLKEM1024` and prints which kind was seen.
- Config flag for a list that prefers or lists the obsolete 0x6399 `X25519Kyber768Draft00` (and 0x639A);
  an observed-handshake flag for the same groups (unit-tested only: the client cannot offer them).
- Manifest schema `1.3`: `results[].policy`, top-level `policies`, `policies.json` (schema-validated).
  Older bundles still load. `verify` checks `policies.json` against the manifest and each state against
  its handshake.
- `make demo` has a 20th and 21st check: each config's `browser-like` handshake matches `web-default`.

- **Policy gate**: `run --baseline` and `diff` flag a config whose policy went from `MATCHES` to
  `DOES_NOT_MATCH` as a regression (exit 1); `--fail-on policy:<id>:<matches|does-not-match|not-evaluated>`
  gates a run, and is refused (exit 2) if the policy is not selected. `diff` pairs an edited config with its
  earlier self by file name for policy changes.
- Policy results say whether a pure (`MLKEM1024`) or hybrid (`SecP384r1MLKEM1024`) ML-KEM-1024 exchange
  was seen; reports count the kinds seen per policy.
- `make demo` has two more checks: `hybrid-removal` flips `web-default` to `DOES_NOT_MATCH`, and the baseline
  gate flags it (23 checks).

### Fixed
- The negotiated protocol is read from the `Protocol :` line of `s_client`, not from the `New, <version>,` field,
  which is the protocol a cipher was introduced in. A TLS 1.2 handshake on `AES256-SHA` was reported as `SSLv3`
  (3 of 3 runs). Found by the experiment 9 corpus.
- A client probe whose output is not valid UTF-8 no longer aborts the run. Found by the experiment 9 corpus:
  nginx with `http2 on` selects `h2` and sends an HTTP/2 SETTINGS frame that `openssl s_client` prints raw, and the
  `tls12-only` profile (3 of 3 runs) raised `UnicodeDecodeError`. The four other profiles were unaffected.
- A TLS-library rejection of a group list no longer reports group `None`. The diagnostic names every
  unrecognised entry, or the whole list when the gateway names none; an obsolete draft group in such a list
  is a LOW-confidence candidate, not a finding.

### Changed
- The parser names `MLKEM512`, `MLKEM768` and `MLKEM1024` canonically.

## [0.2.0] - 2026-12-10 (tagged `v0.2.0`; no GitHub release)

`0.1.0` was the development version of the first public commit and was never tagged or released, so
0.2.0 is the first tagged release. "Breaking" below means breaking relative to that first commit.

### Breaking
- 0.1.0 was never tagged or published, so these changes affect only people who built from main.
- **`diagnose` JSON output changed shape.** It is now an object
  `{schema_version, knowledge_version, tool, measured_utc, images: [...]}` instead of a bare list, and each
  image's `directives` list is now the `keywords` mapping (`{keyword: {accepted, exit_code, evidence}}`).
  Flags, exit codes and `--output` are unchanged. Scripts that read the old list must read `images`.
- Verdict `NO_PQ_CAPABILITY_IN_IMAGE` is now `IMAGE_CAPABILITY_MISSING`.
- `browser-like` and `classical-only` are TLS 1.3 only; `tls12-only` offers `X25519` and `P-256`.
- Manifest schema is `1.2`. Schema 1.0 and 1.1 bundles still load, validate and render; they have no
  `diagnosis`, `environment`, `coverage` or `coverage_state` and those are recomputed where possible.

### Added
- **Mutation coverage** (a harness-quality metric, not a security score): `coverage.json`
  (schema-validated), a table in `summary.md`, a terminal block, support in `report`, and coverage changes
  in `diff` (cells present in only one run are one summary line unless `--verbose`). Per mutation:
  applicable, detected, not detected, and not applicable with a reason: `NOT_APPLIED`, `NO_PQ_TO_LOSE`,
  `BASELINE_NOT_STARTED`, `MUTATED_NOT_STARTED`, `SHADOWED`, `NO_OBSERVABLE_BASELINE`. Not applicable is
  never a pass or a miss. Each mutation record in `manifest.json` carries `coverage_state` and
  `coverage_reason`; the verdict still says what was observed.
- **`verify`**: re-reads a bundle and checks schemas, that `coverage.json` agrees with the manifest,
  saved-config SHA-256s, referenced files and `environment.json`. Exit 0 consistent, 1 problems.
- **Startup-failure diagnostics**: category, owner (`CONFIG`, `PACKAGING_DIVERGENCE`, `ENVIRONMENT`,
  `TLS_LIBRARY`, `UNKNOWN`), confidence, exact error lines, config line, measured conditions and a
  suggested action, in `diagnostics/`, the manifest, `summary.md` and the terminal. A LOW-confidence
  diagnosis never adds a verdict. Official images are recognised by digest, not name.
- Versioned official-image knowledge (`knowledge/official_images.json`) and
  `tools/record_official_image_facts.py`; `diagnose` and the tool share one implementation.
- **Bundle provenance**: `environment.json` and the manifest's `environment` (harness commit, dirty state
  and diff hash, host, Docker, image digests and build flags, client-profile versions, mutation registry
  hash, schema version), with a reason for every null.
- Declarative, versioned client profiles (YAML, schema version 1) with strict validation; `profiles`
  command and `--profiles-dir`. Per-handshake evidence: the exact offer, the ClientHello actually sent
  (`offer_verified`), the server-selected group and an explanation.
- `run --baseline <run>`: compare against an earlier run and exit 1 on regressions (2 for an unusable baseline).
- Verdict `CLASSICAL_FALLBACK_NOT_TESTED`; mutation aliases `pq-group-reorder`, `fallback-removal`,
  `tls13-removal`; the `nginx-tls13-only` synthetic config (refuses a `tls12-only` client, alert 70).
- `make demo` runs on digest-pinned images and has 19 checks, including that the `hybrid-removal`
  coverage denominator contains only configs whose baseline negotiated hybrid.
- README warning that `browser-like` is not a browser-compatibility certification.
- Known issues, measured: nginx follows the client's group order and HAProxy the server's by default, and
  each flips with `ssl_prefer_server_ciphers on` / `prefer-client-ciphers` (docs/known-issues.md).

### Changed
- Fallback is judged on the `classical-only` profile alone.
- Public wording: clients are "deterministic TLS client profiles and real TLS handshakes"; recorded-ClientHello
  replay is not implemented and is a roadmap item.
- Images are resolved with `docker inspect --type image`; `docker image inspect` failed on short names on
  Docker Desktop 4.45.
- `pattern_category` is the canonical diagnosis category; `category` is a documented derived alias.
- `classical-first` that was not detected on a baseline that negotiated no hybrid is `NOT_APPLICABLE` /
  `NO_PQ_TO_LOSE`; one that did negotiate hybrid stays `NOT_DETECTED`.
- `summary.md` groups changed profiles by config, listing only profiles whose outcome changed.
- CI pulls the digests in `images.lock.json` and prints test names and skip reasons (`pytest -v -rs`).

### Fixed
- `invalid-group` edits every existing group list; before, a config with a `server`-level list and no PQ
  group got an `http`-level insert that the server list overrode, giving a false `NOT_DETECTED`.
- Mutations find directives anywhere on a line, not only at its start (single-line `server { ... }`).
- `no-tls13` on HAProxy rewrites an existing `ssl-max-ver` instead of skipping the bind line.
- A mutation overridden by another setting (nginx `ssl_conf_command Groups`, ...) is `SHADOWED`, not a miss.
- `no-tls13` double-inserted `ssl-max-ver`.

## [0.1.0] - 2026-12-09 (first public commit, never tagged)

- nginx and HAProxy support; images selectable by tag or digest; per-image PQ capability probe, TLS library
  detection and recorded digests.
- Offline execution: gateways run with `--network none`; real `openssl s_client` clients join their
  network namespace.
- Client profiles `pq-only`, `browser-like`, `classical-only`, `tls12-only`, `legacy`.
- Seven mutations, including `hybrid-removal` with a strict detection rule.
- Startup-failure classifier with 21 root-cause categories.
- Evidence bundle (`manifest.json` with JSON Schema, `summary.md`, transcripts, logs, diffs).
- Commands `init`, `validate`, `run`, `report`, `diff`, `redact`, `diagnose`.
- Synthetic CC0 configs; unit and Docker integration tests; CI.
