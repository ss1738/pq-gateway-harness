# Claims register

Every factual claim in `README.md` and `docs/*.md` that states a measurement, a count, a version or a
capability, with how it is known. `tools/check_claims.py` runs in CI and fails when a row is malformed,
when a MEASURED row names evidence that does not exist, when a number in the docs disagrees with the
repository, when the README demo block differs from a fresh `make demo`, or when a banned word
(compliant, certified, secure, quantum-proof, score) appears outside a disclaimer.

**Labels.**

- `MEASURED`: observed by running something. The evidence column names a test (`file::test_name`), a saved
  command output under `docs/evidence/`, a repository file, or a primary-source URL that was read.
- `INFERRED`: follows from something measured or from reading the code, but was not itself observed.
  The evidence column says what it follows from.
- `UNVERIFIED`: stated, but not checked here. Treat it as a lead.

"Last verified" is the date the evidence was last produced or re-run. Integration tests need Docker and the
two gateway images; they ran in the full suite on that date and in CI.

## Behaviour and privacy

| ID | Claim | Source | Label | Evidence | Last verified |
|---|---|---|---|---|---|
| C001 | Each gateway container runs with `--network none`. | README.md#offline-first-and-privacy; docs/privacy.md | MEASURED | `tests/integration/test_demo.py::test_gateways_never_get_a_network` | 2026-12-10 |
| C002 | A test client placed in the gateway's network namespace has no route out (connecting to 1.1.1.1:443 fails with "Network is unreachable"). | README.md#offline-first-and-privacy | MEASURED | `docs/evidence/behaviours.txt` | 2026-12-10 |
| C003 | The harness package imports no network client (socket, ssl, http, urllib, requests, httpx, aiohttp, asyncio and similar); there is no telemetry code. | README.md#what-it-does-not-do; docs/privacy.md | MEASURED | `tools/check_claims.py::check_network` | 2026-12-10 |
| C004 | During `run`, the harness connects only to the containers it started. | README.md#what-it-does-not-do | INFERRED | Follows from C001, C002 and C003. It shells out to the `docker` CLI, which is outside what C003 inspects, so no test asserts it end to end. | 2026-12-10 |
| C005 | A missing image is an error and is never pulled implicitly (exit code 2, nothing pulled). | README.md#offline-first-and-privacy; docs/privacy.md | MEASURED | `docs/evidence/behaviours.txt` | 2026-12-10 |
| C006 | `init` builds the TLS client image from `debian:trixie-slim` plus the `openssl` package, over the network. | docs/privacy.md; docs/architecture.md | INFERRED | Read from `src/pq_gateway_harness/docker/client_image.py`; the build was run but its network use was not captured. | 2026-12-10 |
| C007 | Config and certificate files are mounted into the gateway read-only. | docs/privacy.md | INFERRED | Read from the `:ro` mount arguments in `src/pq_gateway_harness/docker/session.py`; no test asserts it. | 2026-12-10 |
| C008 | `redact` removes config text, masks IP addresses, common host-name patterns and home paths, and sets `run.redacted`. | docs/privacy.md | MEASURED | `tests/unit/test_results.py::test_redact_removes_configs_and_marks_the_manifest` | 2026-12-10 |
| C009 | `redact` is best effort and misses unusual host names. | docs/privacy.md | INFERRED | It works from patterns (`tests/unit/test_results.py::test_scrub_masks_hosts_ips_and_paths_but_keeps_the_harness_name`); what it misses is not enumerated. | 2026-12-10 |
| C010 | The original config text is never modified by a mutation. | docs/mutations.md | MEASURED | `tests/unit/test_mutations.py::test_original_text_is_never_modified` | 2026-12-10 |
| C011 | The client is OpenSSL 3.5.10 (`pqgh-client:0.1`), and lists `X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024` and `MLKEM1024`. | README.md; docs/known-issues.md#7 | MEASURED | `docs/evidence/client-openssl-groups.txt` | 2026-12-10 |
| C012 | Each of those four groups was offered (ClientHello carried it with a key share) and served by nginx 1.29 and HAProxy 3.2. | docs/known-issues.md#7; docs/client-profiles.md | MEASURED | `tests/integration/test_policies.py::test_each_group_is_offered_verified_and_served_alone` | 2026-12-10 |
| C013 | A profile's offer is checked against the ClientHello that was actually sent, and an unverified offer is not trusted. | README.md; docs/client-profiles.md | MEASURED | `tests/unit/test_evidence.py::test_offer_verification_catches_a_client_that_sent_something_else` | 2026-12-10 |
| C014 | Client profiles are generated from a declared offer; they are not byte-identical to any real browser. | README.md | INFERRED | True by construction (`source: generated-profile` in `src/pq_gateway_harness/clients/definitions/browser-like.yaml`); no ClientHello was compared with a real browser's. | 2026-12-10 |
| C015 | Replaying recorded ClientHellos is not implemented. | README.md; docs/client-profiles.md; docs/roadmap.md | MEASURED | `tests/unit/test_profiles.py::test_invalid_profiles_are_rejected_with_a_specific_message` | 2026-12-10 |
| C016 | The built-in profiles offer what the client-profiles table says. | docs/client-profiles.md | MEASURED | `tests/unit/test_profiles.py::test_builtin_profiles_match_the_documented_offers` | 2026-12-10 |
| C017 | Adding a client profile needs only a YAML file, and a user profile cannot reuse a built-in id. | README.md; docs/client-profiles.md | MEASURED | `tests/unit/test_profiles.py::test_adding_a_profile_needs_only_a_yaml_file` | 2026-12-10 |

## Versions, counts and environment

| ID | Claim | Source | Label | Evidence | Last verified |
|---|---|---|---|---|---|
| C020 | The README demo block is real output of `make demo` (23 checks, all passing, on the digest-pinned images). | README.md#quickstart | MEASURED | `tools/check_claims.py::check_demo` | 2026-12-10 |
| C021 | There are 13 synthetic configs. | README.md; docs/mutations.md; docs/roadmap.md | MEASURED | `configs/synthetic/manifest.yaml` | 2026-12-10 |
| C022 | The README mutation-coverage table is real output (47 detected of 50 applicable, 3 not detected, 41 not applicable). | README.md#mutation-coverage | MEASURED | `docs/evidence/coverage-synthetic.txt` | 2026-12-10 |
| C023 | The coverage table's client profiles are `pq-only`, `browser-like` and `classical-only`, from the project file `init` writes. | README.md#mutation-coverage | MEASURED | `.pq-gateway-harness.yaml` | 2026-12-10 |
| C024 | With no project file, the default client matrix is five profiles, including `tls12-only` and `legacy`. | README.md#mutation-coverage | MEASURED | `tests/unit/test_profiles.py::test_builtin_profiles_match_the_documented_offers` | 2026-12-10 |
| C025 | Python 3.11 or newer is needed; the unit tests pass on 3.11.15, 3.13.5 and 3.15.0 locally and on 3.12 in CI. | README.md#quickstart | MEASURED | `docs/evidence/python-versions.txt` | 2026-12-10 |
| C026 | The integration tests and the demo pass on Linux CI (ubuntu-latest, Docker) with images pulled by digest. | README.md#quickstart | MEASURED | `.github/workflows/ci.yml` | 2026-12-10 |
| C027 | The official images measured are nginx 1.25.5 / 1.27.5 (OpenSSL 3.0.x), nginx 1.29.8 (OpenSSL 3.5.5) and HAProxy 2.8.33, 3.0.32, 3.2.28 (OpenSSL 3.5.9), with the digests listed. | docs/known-issues.md; docs/diagnostics.md | MEASURED | `src/pq_gateway_harness/knowledge/official_images.json` | 2026-12-09 |
| C028 | The `images.lock.json` digests are the images the demo runs on. | README.md#quickstart | MEASURED | `tests/unit/test_demo.py::test_repo_lock_file_pins_digests` | 2026-12-10 |
| C029 | The synthetic configs are CC0-1.0; the package is Apache-2.0. | README.md#license | MEASURED | `configs/synthetic/manifest.yaml` | 2026-12-10 |
| C030 | `nginx:1.25` and `nginx:1.27` (OpenSSL 3.0) reject a config naming `X25519MLKEM768`; `nginx:1.29` (OpenSSL 3.5) accepts it. | README.md#why-the-image-and-the-tls-library-matter; docs/known-issues.md#4 | MEASURED | `tests/fixtures/gateway_logs/nginx-1.25-mlkem.check.log` | 2026-12-09 |
| C031 | A config with no group list still negotiates hybrid on nginx 1.29 because the OpenSSL 3.5 default includes it. | docs/known-issues.md; docs/mutations.md | MEASURED | `tests/integration/test_demo.py::test_valid_hybrid_configs_negotiate_hybrid_and_the_mutation_is_detected` | 2026-12-10 |
| C032 | The host's own OpenSSL (4.0.3) lists `curveSM2` and `curveSM2MLKEM768` in addition; the client image does not. | docs/known-issues.md#7 | MEASURED | `docs/evidence/client-openssl-groups.txt` | 2026-12-10 |

## Mutations, coverage and the group-order difference

| ID | Claim | Source | Label | Evidence | Last verified |
|---|---|---|---|---|---|
| C040 | `hybrid-removal` is detected when a client that negotiated hybrid no longer does, and the denominator is only configs whose baseline negotiated hybrid. | README.md; docs/mutations.md | MEASURED | `tests/unit/test_verdicts.py::test_hybrid_removal_detected_only_when_there_was_hybrid` | 2026-12-10 |
| C041 | A not-applicable coverage cell is never counted as a pass or a miss, and always carries a reason. | README.md; docs/mutations.md | MEASURED | `tests/integration/test_demo.py::test_coverage_json_is_in_the_bundle_valid_and_denominator_is_hybrid_baselines_only` | 2026-12-10 |
| C042 | nginx 1.29 follows the client's group order by default; HAProxy 3.2 follows the server's; each flips with `ssl_prefer_server_ciphers on` / `prefer-client-ciphers`. | docs/known-issues.md#5; docs/mutations.md | MEASURED | `tests/integration/test_mutation_scopes.py::test_classical_first_depends_on_nginx_server_preference` | 2026-12-10 |
| C043 | The HAProxy half of C042. | docs/known-issues.md#5 | MEASURED | `tests/integration/test_mutation_scopes.py::test_classical_first_on_haproxy_follows_server_order_unless_prefer_client_ciphers` | 2026-12-10 |
| C044 | C042 holds for one client (OpenSSL 3.5.10) and should not be read as general nginx or HAProxy behaviour. | docs/known-issues.md#5 | INFERRED | The measurement used one client; other clients were not tried. | 2026-12-10 |
| C045 | `ssl_conf_command Groups` shadows `hybrid-removal` and `classical-first` on nginx, but `invalid-group` is still rejected. | docs/mutations.md | MEASURED | `tests/integration/test_mutation_scopes.py::test_ssl_conf_command_groups_shadows_the_group_mutations` | 2026-12-10 |
| C046 | `invalid-group` is detected on a config with a server-level list and no PQ group. | docs/mutations.md | MEASURED | `tests/integration/test_mutation_scopes.py::test_invalid_group_is_detected_on_a_config_with_a_server_level_list_and_no_pq_group` | 2026-12-10 |
| C047 | On a TLS 1.2-only config, `no-classical-fallback` has no effect on TLS 1.3 clients and is detected once `tls12-only` is added. | README.md; docs/mutations.md | MEASURED | `tests/integration/test_mutation_scopes.py::test_tls12_only_config_is_unobservable_to_tls13_clients_but_the_mutation_does_work` | 2026-12-10 |
| C048 | A `classical-first` miss on a baseline that negotiated hybrid stays NOT_DETECTED. | docs/mutations.md | MEASURED | `tests/integration/test_mutation_scopes.py::test_classical_first_that_negotiated_hybrid_is_still_a_miss_on_nginx` | 2026-12-10 |
| C049 | `no-tls13` on HAProxy rewrites an existing `ssl-max-ver`. | docs/mutations.md | MEASURED | `tests/unit/test_mutations.py::test_no_tls13_replaces_an_existing_haproxy_ssl_max_ver` | 2026-12-10 |

## Diagnostics and startup failures

| ID | Claim | Source | Label | Evidence | Last verified |
|---|---|---|---|---|---|
| C060 | HAProxy 2.8.33 rejects `ssl-default-server-curves`; 3.0.32 and 3.2.28 accept it. | docs/diagnostics.md; docs/known-issues.md#3 | MEASURED | `tests/integration/test_diagnostics_versions.py::test_haproxy_28_rejects_ssl_default_server_curves_with_a_version_specific_diagnosis` | 2026-12-10 |
| C061 | The 3.0 and 3.2 half of C060. | docs/diagnostics.md | MEASURED | `tests/integration/test_diagnostics_versions.py::test_haproxy_30_and_32_accept_ssl_default_server_curves` | 2026-12-10 |
| C062 | Whether HAProxy 2.8 documents `ssl-default-server-curves` (the manual was only partly read). | docs/known-issues.md#3 | UNVERIFIED | The docs already say so; the build tested rejects it, the manual was not read in full. | 2026-12-10 |
| C063 | `/etc/haproxy/errors/400.http` is absent and `/usr/local/etc/haproxy/errors/400.http` present in the official HAProxy images, so a Debian-path errorfile is a packaging divergence in a custom image. | docs/known-issues.md#1; docs/diagnostics.md | MEASURED | `tests/integration/test_packaging_divergence.py::test_missing_errors_dir_in_a_custom_image_is_a_measured_packaging_divergence` | 2026-12-10 |
| C064 | A diagnosis names the group(s) a TLS library rejected, never `None`. | docs/diagnostics.md | MEASURED | `tests/unit/test_diagnostics.py::test_no_nginx_group_rejection_ever_prints_none` | 2026-12-10 |
| C065 | Official images are recognised by digest, not by name. | docs/diagnostics.md | MEASURED | `tests/unit/test_diagnostics.py::test_vocabularies_match_the_spec` | 2026-12-10 |
| C066 | A startup failure always gets a diagnosis with an owner and a confidence, in the bundle. | README.md#startup-failures-are-diagnosed | MEASURED | `tests/integration/test_demo.py::test_real_failures_carry_evidence_backed_diagnoses` | 2026-12-10 |
| C067 | Every bundle records its provenance (`environment.json`: harness commit, dirty state, host, Docker, image digests, profile versions, mutation registry hash). | README.md | MEASURED | `tests/integration/test_demo.py::test_bundle_provenance_is_complete` | 2026-12-10 |
| C068 | Pattern matching for diagnoses is on the English error text of the versions measured; an unfamiliar wording falls back to `UNKNOWN_STARTUP_FAILURE`. | docs/diagnostics.md | INFERRED | By design of the classifier; only the versions in C027 were exercised. | 2026-12-10 |

## Results, schema and the regression gate

| ID | Claim | Source | Label | Evidence | Last verified |
|---|---|---|---|---|---|
| C080 | `verify` accepts a real bundle and catches an edited `coverage.json`. | README.md; docs/result-schema.md | MEASURED | `tests/integration/test_demo.py::test_verify_accepts_a_real_bundle_and_catches_tampering` | 2026-12-10 |
| C081 | A schema 1.0 bundle (no diagnosis) still loads and renders. | docs/result-schema.md | MEASURED | `tests/unit/test_results.py::test_schema_1_0_bundle_without_diagnosis_still_loads_and_renders` | 2026-12-10 |
| C082 | A manifest without policies loads and reports no policy section. | docs/result-schema.md; docs/policies.md | MEASURED | `tests/unit/test_policies.py::test_a_manifest_without_policies_still_loads_and_reports_nothing` | 2026-12-10 |
| C083 | A run has no regressions against itself, and lost hybrid, lost fallback, a failed handshake, a config that stops starting and a mutation no longer detected are regressions. | README.md#regression-checks-in-ci | MEASURED | `tests/unit/test_regress.py::test_lost_hybrid_is_a_regression` | 2026-12-10 |
| C084 | Configs are matched by manifest id, or by file name, so an edited config is compared with its earlier self. | README.md#regression-checks-in-ci | MEASURED | `tests/unit/test_regress.py::test_edited_config_with_hash_id_still_matches_by_file_name` | 2026-12-10 |
| C085 | Image and TLS-client changes are shown as information, not regressions. | README.md#regression-checks-in-ci | MEASURED | `tests/unit/test_regress.py::test_image_and_client_changes_are_informational_only` | 2026-12-10 |
| C086 | New configs and improvements never fail a `--baseline` run. | README.md#regression-checks-in-ci | MEASURED | `tests/unit/test_regress.py::test_a_config_dropped_from_the_run_is_a_regression_a_new_one_is_not` | 2026-12-10 |
| C087 | `--image nginx=registry.example/my-nginx:tag` selects the gateway for your own image. | README.md#supported-gateways-and-clients | MEASURED | `tests/unit/test_gateways.py::test_image_to_gateway` | 2026-12-10 |
| C088 | `make demo` exits 1 when a check fails. | README.md#quickstart | MEASURED | `tests/unit/test_demo.py::test_undetected_mutation_fails` | 2026-12-10 |
| C089 | A LOW-confidence diagnosis never changes a verdict. | docs/diagnostics.md | INFERRED | Verdict code reads the diagnosis only when it is not LOW; `tests/unit/test_verdicts.py::test_library_limitation_is_reported_as_an_image_limitation` covers one path, not LOW specifically. | 2026-12-10 |

## Policies

| ID | Claim | Source | Label | Evidence | Last verified |
|---|---|---|---|---|---|
| C100 | Each of the four policies matches or does not match as the policy table says, for each group served alone, on nginx 1.29 and HAProxy 3.2. | README.md#key-exchange-policies; docs/policies.md | MEASURED | `tests/integration/test_policies.py::test_policy_states_for_each_group_served_alone` | 2026-12-10 |
| C101 | `cnsa-kex` (version 2) rejects a hybrid `SecP384r1MLKEM1024` handshake; `cnsa-kex-allow-hybrid` accepts it and says which kind was seen. | docs/policies.md | MEASURED | `tests/integration/test_policies.py::test_strict_cnsa_kex_rejects_hybrid_and_the_allow_hybrid_policy_reports_the_kind` | 2026-12-10 |
| C102 | A 768-class result fails the CNSA policies and the reason says so. | docs/policies.md | MEASURED | `tests/integration/test_policies.py::test_a_768_only_result_fails_cnsa_kex_and_says_so` | 2026-12-10 |
| C103 | A config that lists `X25519Kyber768Draft00` first is flagged, whether or not it starts; nginx 1.29 refuses to start with it. | docs/policies.md | MEASURED | `tests/integration/test_policies.py::test_a_config_that_prefers_the_obsolete_group_is_flagged_whether_or_not_it_starts` | 2026-12-10 |
| C104 | The flag for an obsolete group seen in a handshake works. | docs/policies.md | INFERRED | Unit-tested on a constructed handshake record only (`tests/unit/test_policies.py::test_an_obsolete_group_in_a_handshake_is_flagged`); no live server produced one. | 2026-12-10 |
| C105 | A policy that went from MATCHES to DOES_NOT_MATCH fails `run --baseline` and `diff`, and `--fail-on policy:<id>:<state>` gates a run. | docs/policies.md; README.md | MEASURED | `tests/integration/test_policies.py::test_a_config_that_stops_matching_web_default_fails_the_baseline_gate_and_diff` | 2026-12-10 |
| C106 | A `--fail-on` gate on a policy that is not selected is refused before any container starts. | docs/policies.md | MEASURED | `tests/integration/test_policies.py::test_a_gate_on_a_policy_that_is_not_selected_is_refused_before_any_container_starts` | 2026-12-10 |
| C107 | Policy results never use the words compliant or certified. | README.md; docs/policies.md | MEASURED | `tests/unit/test_policies.py::test_no_output_says_compliant_or_certified` | 2026-12-10 |
| C108 | `draft-becker-cnsa2-tls-profile-06` specifies pure ML-KEM-1024 (0x0202), says a CNSA TLS server must not accept any other algorithm, and does not mention hybrid groups; its header lists A. Becker and M. Jenkins (NSA-CCSS), Intended Status Informational. | docs/policies.md | MEASURED | `https://www.ietf.org/archive/id/draft-becker-cnsa2-tls-profile-06.html` | 2026-12-10 |
| C109 | The draft is an individual Internet-Draft. | docs/policies.md | UNVERIFIED | Stated by the maintainer; the draft's own header says "Network Working Group" and its name is `draft-becker-...` (not `draft-ietf-...`), which suggests but does not prove it. | 2026-12-10 |
| C110 | The NSA CNSA 2.0 FAQ says the two quoted sentences, and names IKEv2 as the exception. | docs/policies.md | UNVERIFIED | Quoted as supplied by the maintainer. The NSA host answered "Access Denied" to an automated download on 2026-12-10, so the FAQ was not read here. Source: `https://media.defense.gov/2022/Sep/07/2003071836/-1/-1/1/CSI_CNSA_2.0_FAQ_.PDF` | 2026-12-10 |
| C111 | The December advisory's RFC 10024 hybrid wording. | docs/policies.md | UNVERIFIED | Not read; the docs make no claim about it. | 2026-12-10 |

## Repository and process

| ID | Claim | Source | Label | Evidence | Last verified |
|---|---|---|---|---|---|
| C120 | GitHub private vulnerability reporting is available on the repository. | SECURITY.md | UNVERIFIED | Measured as **disabled** on 2026-12-10 (`gh api repos/ss1738/pq-gateway-harness/private-vulnerability-reporting` returned `{"enabled":false}`). The maintainer has to enable it; SECURITY.md states a fallback. | 2026-12-10 |

## Release and supply chain

| ID | Claim | Source | Label | Evidence | Last verified |
|---|---|---|---|---|---|
| C130 | Every GitHub Action in the workflows is pinned by full commit SHA with a version comment, except the SLSA generator, which must be referenced by tag. | docs/releasing.md | MEASURED | `tests/unit/test_workflows.py::test_every_action_is_pinned_by_full_commit_sha_with_a_version_comment` | 2026-12-10 |
| C131 | CI installs dependencies from a lockfile with hashes and pip rejects anything else. | docs/releasing.md | MEASURED | `tests/unit/test_workflows.py::test_ci_installs_from_the_hashed_lockfile` | 2026-12-10 |
| C132 | The SLSA generator fails when referenced by commit hash (it must be `@vX.Y.Z`). | docs/releasing.md | MEASURED | `https://github.com/slsa-framework/slsa-github-generator/blob/main/internal/builders/generic/README.md` and `docs/evidence/slsa-tooling-status.txt` | 2026-12-10 |
| C133 | `slsa-github-generator` and `slsa-verifier` are archived upstream. | docs/releasing.md | MEASURED | `docs/evidence/slsa-tooling-status.txt` | 2026-12-10 |
| C134 | Both workflows pass `actionlint` 1.7.12. | docs/releasing.md | MEASURED | `docs/evidence/actionlint.txt` | 2026-12-10 |
| C135 | cosign v3.1.5 accepts `--bundle` on `sign-blob` and `verify-blob`, and `--certificate-identity` and `--certificate-oidc-issuer` on `verify-blob`. | docs/releasing.md | MEASURED | `docs/evidence/cosign-flags.txt` | 2026-12-10 |
| C136 | The build, SBOM and hashing steps of the release workflow run on Linux with Python 3.12 and produce a wheel, an sdist and a CycloneDX 1.6 SBOM. | docs/releasing.md | MEASURED | `docs/evidence/release-build-dry-run.txt` | 2026-12-10 |
| C137 | The release workflow signs, attests and creates a draft release on a real tag push. | docs/releasing.md | MEASURED | `https://github.com/ss1738/pq-gateway-harness/actions/runs/50015084591`, `docs/evidence/release-v0.3.0/release-run.txt`, `https://github.com/ss1738/pq-gateway-harness/releases/tag/v0.3.0` | 2026-12-17 |
| C138 | The `cosign verify-blob` and `slsa-verifier verify-artifact` commands in docs/releasing.md verify a real release. | docs/releasing.md | MEASURED | `docs/evidence/release-v0.3.0/verify.log`, `docs/evidence/release-v0.3.0/tools.txt`, `docs/evidence/release-v0.3.0/SHA256SUMS.txt` | 2026-12-17 |

## Policies and supported versions

| ID | Claim | Source | Label | Evidence | Last verified |
|---|---|---|---|---|---|
| C140 | The manifest schema accepts 1.0 to 1.4, the documented table lists the same versions, and the harness writes the newest. | docs/schema-policy.md; docs/result-schema.md | MEASURED | `tests/unit/test_schema_policy.py::test_the_documented_version_table_lists_exactly_the_accepted_versions` | 2026-12-10 |
| C141 | `verify` refuses a bundle with an unlisted schema version (exit 1); `report` refuses it too (exit 2). | docs/schema-policy.md | MEASURED | `docs/evidence/environment-and-unknown-schema.txt`, `tests/unit/test_results.py::test_report_refuses_an_unknown_schema` | 2026-12-17 |
| C142 | A 1.0 bundle loads; an old bundle without `coverage.json` verifies with a warning; old manifests have coverage recomputed. | docs/schema-policy.md | MEASURED | `tests/unit/test_verify.py::test_an_old_bundle_without_coverage_json_still_verifies_with_a_warning` | 2026-12-10 |
| C143 | Bundles of schema 1.1 and 1.2 load. | docs/schema-policy.md | INFERRED | The schema lists them and the code handles the missing fields, but no frozen 1.1 or 1.2 bundle exists to load. | 2026-12-10 |
| C144 | The deprecation window (two minor releases and six months) and the acknowledgement and update times in SECURITY.md are the maintainer's commitments. | docs/schema-policy.md; SECURITY.md | UNVERIFIED | They are promises, not facts about the code. Nothing can measure them yet. | 2026-12-10 |
| C145 | Docker Desktop 28.3.3 (`linux/arm64`) was the engine for every local measurement. | docs/supported-versions.md | MEASURED | `docs/evidence/environment-and-unknown-schema.txt` | 2026-12-10 |
| C146 | nginx 1.29 and HAProxy 3.2 are exercised in full, in CI and locally. | docs/supported-versions.md | MEASURED | `tests/integration/conftest.py` | 2026-12-10 |
| C147 | The HAProxy 2.8 and 3.0 integration tests are skipped in CI because the images are not pulled there. | docs/supported-versions.md | MEASURED | `tests/integration/test_diagnostics_versions.py` | 2026-12-09 |
| C148 | The Docker version and architecture on GitHub Actions runners. | docs/supported-versions.md | UNVERIFIED | Never recorded; CI results are known only to pass. | 2026-12-10 |
| C149 | The client image base is pinned by digest, but the `openssl` package is installed by `apt-get` at build time, so the client's OpenSSL version can still change on rebuild. | docs/supported-versions.md | MEASURED | `docs/evidence/client-pinned-base-build.txt` | 2026-12-10 |

## Scorecard

| ID | Claim | Source | Label | Evidence | Last verified |
|---|---|---|---|---|---|
| C150 | OpenSSF Scorecard v5.7.0 scores the pushed repository (origin/main at bcc8b3f) 4.1 / 10. | docs/evidence/README.md | MEASURED | `docs/evidence/scorecard-remote-pushed-bcc8b3f.txt` | 2026-12-10 |
| C151 | In local mode, a clean export of the current commit scores 9.1 / 10 over the 9 checks that mode runs, and does not run the repository-settings checks. | docs/evidence/README.md | MEASURED | `docs/evidence/scorecard-local-4d1f606.txt` | 2026-12-10 |
| C152 | The score of the repository on GitHub after these commits are pushed. | none | UNVERIFIED | Not measured: commits have been pushed, but the repository score has not been checked. Pinned actions, Dependabot, CodeQL and SECURITY.md should raise four checks, but that is a prediction. | 2026-12-17 |

## Experiments (docs/experiments/)

| ID | Claim | Source | Label | Evidence | Last verified |
|---|---|---|---|---|---|
| C160 | The nginx image links OpenSSL 3.5.5 (Debian 3.5.5-1~deb13u2, below 3.5.6 upstream); the HAProxy image links 3.5.9. | docs/experiments/README.md | MEASURED | `docs/experiments/evidence/image-openssl-versions.txt` | 2026-12-10 |
| C161 | With `DEFAULT` in the group list, upstream OpenSSL 3.5.5 sends no HelloRetryRequest to a client that supports X25519MLKEM768 but sends only an X25519 share, and negotiates X25519; upstream 3.5.6 sends one and negotiates the hybrid group. | docs/experiments/01-cve-2026-2673.md | MEASURED | `docs/experiments/evidence/exp1/results.json` | 2026-12-10 |
| C162 | The pinned nginx image, below 3.5.6 by version, does not show that behaviour (it sends an HRR and negotiates the hybrid group). | docs/experiments/01-cve-2026-2673.md; docs/known-issues.md | MEASURED | `docs/experiments/evidence/exp1/results.json` | 2026-12-10 |
| C163 | Debian lists CVE-2026-2673 as fixed in trixie 3.5.5-1~deb13u2. | docs/experiments/README.md | MEASURED | `docs/experiments/evidence/debian-tracker-CVE-2026-2673.html` | 2026-12-10 |
| C164 | The nginx image fixes it through a Debian backport. | docs/experiments/01-cve-2026-2673.md | INFERRED | Debian's tracker lists the fix in this package version and the behaviour matches; the patch itself was not inspected. | 2026-12-10 |
| C165 | The symptom also occurs in nginx or HAProxy built on an unpatched OpenSSL 3.5.5. | docs/experiments/01-cve-2026-2673.md | UNVERIFIED | Not tested; measured on `openssl s_server` only. | 2026-12-10 |
| C166 | On a default config, nginx, HAProxy and upstream s_server 3.5.5 and 3.5.6 send an HRR to a deferring client and finish hybrid. | docs/experiments/02-hrr-default-config.md | MEASURED | `docs/experiments/evidence/exp2/results.json` | 2026-12-10 |
| C167 | A resumed hybrid session reports `Reused, TLSv1.3`, the same group, `psk_dhe_ke`, and a ServerHello key_share for X25519MLKEM768. | docs/experiments/03-resumption.md | MEASURED | `docs/experiments/evidence/exp3/results.json` | 2026-12-10 |
| C168 | A hybrid edge (nginx or HAProxy) in front of a classical-only nginx origin negotiates X25519MLKEM768 on the client leg and X25519 on the upstream leg. | docs/experiments/04-edge-hybrid-origin-classical.md | MEASURED | `docs/experiments/evidence/exp4/results.json` | 2026-12-10 |
| C169 | The harness detects a HelloRetryRequest and reads the final ServerHello separately. | docs/experiments/README.md | MEASURED | `tests/unit/test_parse.py::test_a_hello_retry_request_is_detected_and_is_not_taken_for_the_final_server_hello` | 2026-12-10 |
| C170 | The `DEFAULT` finding is POSSIBLE/LOW, OBSERVED/MEDIUM or NOT_EXHIBITED/MEDIUM, and is absent for a fixed-range library or no keyword. | docs/experiments/01-cve-2026-2673.md | MEASURED | `tests/unit/test_findings.py::test_the_debian_patched_nginx_image_is_not_exhibited_from_a_real_trace` | 2026-12-10 |
| C171 | On the real pinned images the nginx finding is NOT_EXHIBITED and HAProxy has none. | docs/experiments/01-cve-2026-2673.md | MEASURED | `tests/integration/test_findings.py::test_nginx_image_with_default_and_a_deferring_client_is_not_exhibited` | 2026-12-10 |
| C172 | The OBSERVED state is reachable on a pinned gateway image. | docs/experiments/01-cve-2026-2673.md | UNVERIFIED | No pinned image reproduces it; tested only on the saved upstream s_server trace. | 2026-12-10 |

## Policy gate (`gate` command)

| ID | Claim | Source | Label | Evidence | Last verified |
|---|---|---|---|---|---|
| C180 | `gate` exits 0 when every target matches, 1 when an observed handshake does not match, and 2 when evidence is missing or invalid. | docs/policies.md | MEASURED | `tests/unit/test_bundle_gate.py::test_a_mismatch_fails_with_exit_1_and_names_the_group_and_the_reason` | 2026-12-10 |
| C181 | An unverified ClientHello, a baseline that did not start, a profile not run, a policy not evaluated in the bundle, a missing handshake record, an empty result list and a schema 1.2 or older bundle each exit 2, never 0. | docs/policies.md | MEASURED | `tests/unit/test_bundle_gate.py::test_an_unverified_clienthello_is_missing_evidence_never_a_pass` | 2026-12-10 |
| C182 | Exit 2 outranks exit 1 when both missing evidence and a failure are present. | docs/policies.md | MEASURED | `tests/unit/test_bundle_gate.py::test_missing_evidence_outranks_a_failure_and_a_pass` | 2026-12-10 |
| C183 | An unreadable, non-JSON or schema-invalid manifest and an unknown policy exit 2. | docs/policies.md | MEASURED | `tests/unit/test_bundle_gate.py::test_the_command_exits_2_when_the_bundle_cannot_be_read_or_validated` | 2026-12-10 |

## SARIF output

| ID | Claim | Source | Label | Evidence | Last verified |
|---|---|---|---|---|---|
| C190 | Gate SARIF for a passing, a failing and a missing-evidence bundle validates against the official SARIF 2.1.0 schema (draft-04, vendored unmodified). | docs/policies.md | MEASURED | `tests/unit/test_sarif.py::test_a_failing_bundle_validates_and_maps_to_error` | 2026-12-10 |
| C191 | The vendored schema is the file published by OASIS (SHA-256 recorded) and the validator rejects a log with a missing message or an invalid level. | tests/vendor/SARIF-SOURCE.md | MEASURED | `tests/unit/test_sarif.py::test_the_validator_rejects_a_broken_log` | 2026-12-10 |
| C192 | Policy mismatch and missing evidence map to `error`, a POSSIBLE finding to `note`, an OBSERVED finding to `warning`. | docs/policies.md | MEASURED | `tests/unit/test_sarif.py::test_findings_map_possible_to_note_and_observed_to_warning_and_validate` | 2026-12-10 |
| C193 | Every SARIF result has exactly one repo-relative location (config root, then bundle copy, then `--location-uri`); with none the command exits 2 and writes nothing; the line is 1 unless known and the file hash matches. | docs/policies.md | MEASURED | `tests/unit/test_sarif.py::test_the_command_exits_2_writes_nothing_and_says_why` | 2026-12-10 |
| C195 | The only fingerprint is `primaryLocationLineHash` (`<32 hex>:<n>`), identical across two runs with different run ids, timestamps and bundle paths. Also identical across two real local runs of 4 results each (bundles 20261210T130353Z and 20261210T130402Z), and equal on macOS to the values GitHub stored from the Linux CI run, so it does not depend on the machine. | docs/policies.md | MEASURED | `tests/unit/test_sarif.py::test_two_runs_give_identical_fingerprints_despite_new_run_ids_timestamps_and_bundle_paths`, `docs/evidence/action-run/fingerprint-experiment.txt` | 2026-12-10 |
| C194 | GitHub Code Scanning accepts this SARIF on upload. Two uploads (push run 48548705693, manual run 48549454655) each ended "Successfully uploaded results" and "Analysis upload status is complete"; both analyses show results_count 2 and an empty error. | docs/policies.md | MEASURED | `docs/evidence/action-run/summary.md`, `docs/evidence/action-run/code-scanning-analyses.json` | 2026-12-10 |

## GitHub Action

| ID | Claim | Source | Label | Evidence | Last verified |
|---|---|---|---|---|---|
| C200 | The action's gate script sets exit-code 0, 1 and 2 for a passing, a mismatching and an unverified bundle, and writes SARIF only when asked. | docs/github-action.md | MEASURED | `tests/unit/test_action.py::test_a_policy_mismatch_sets_exit_code_1_and_the_sarif_holds_the_result` | 2026-12-10 |
| C201 | With no resolvable location the script writes no SARIF and sets exit-code 2; `upload-sarif` without `sarif-output` is refused. | docs/github-action.md | MEASURED | `tests/unit/test_action.py::test_a_sarif_that_cannot_be_located_turns_a_failing_gate_into_exit_2_and_writes_nothing` | 2026-12-10 |
| C202 | The upload step runs only when `upload-sarif` is "true" and a file was written; every third-party action is pinned by full SHA with a version comment (SLSA generator in release.yml excepted). | docs/github-action.md | MEASURED | `tests/unit/test_action.py::test_every_third_party_action_is_pinned_by_full_sha_with_a_version_comment` | 2026-12-10 |
| C203 | The Code Scanning alerts API lists the uploaded results as open `PQGH001` alerts anchored at line 1 of the two config files, and a second upload of the same results created no further alerts (2 alerts after 2 uploads). | docs/github-action.md | MEASURED | `docs/evidence/action-run/summary.md`, `docs/evidence/action-run/code-scanning-alerts-all.json` | 2026-12-10 |
| C204 | The composite action's own steps (setup-python, hashed install, gate, upload-sarif) ran on a GitHub `ubuntu-latest` runner in both Action test runs, and the jobs concluded success; the failing-bundle step exited 1 as designed. | docs/github-action.md | MEASURED | `docs/evidence/action-run/summary.md`, `docs/evidence/action-run/job-log-dispatch.txt` | 2026-12-10 |

## Experiment 5: split ClientHello

| ID | Claim | Source | Label | Evidence | Last verified |
|---|---|---|---|---|---|
| C210 | The hybrid-first ClientHello of `hybrid-eager` is 1,480 bytes on the wire; the `hybrid-deferred` one is 260 bytes. | docs/experiments/05-split-clienthello.md | MEASURED | `docs/experiments/evidence/exp5/summary.md` | 2026-12-10 |
| C211 | nginx and HAProxy (pinned images) completed 3/3 handshakes with `X25519MLKEM768` and no HRR when that hello arrived in 2 or 3 segments, as in the unsegmented control. | docs/experiments/05-split-clienthello.md | MEASURED | `docs/experiments/evidence/exp5/results.json` | 2026-12-10 |
| C212 | A TCPMSS clamp alone left the hello in one captured segment on loopback; with TSO/GSO/GRO off it was 524+524+432 bytes. | docs/experiments/05-split-clienthello.md | MEASURED | `docs/experiments/evidence/exp5/summary.md` | 2026-12-10 |
| C213 | When a simulated box forwards only the first 100 bytes, nginx leaves the client hanging (exit 124, no error text) and HAProxy closes at its 5 s timeout (`unexpected eof`). | docs/experiments/05-split-clienthello.md | MEASURED | `docs/experiments/evidence/exp5/results.json` | 2026-12-10 |
| C214 | Real middleboxes, firewalls or load balancers fail or succeed on a split ClientHello. | docs/experiments/05-split-clienthello.md | UNVERIFIED | Not tested: loopback only, no real device in the path. Cloudflare reports ~0.34% of scanned origins failing; that figure was not reproduced. | 2026-12-10 |
| C215 | The harness detects a ClientHello-splitting middlebox failure. | docs/experiments/05-split-clienthello.md | UNVERIFIED | The harness was not run through any of these paths; the experiment used the raw client. | 2026-12-10 |

## Experiment 6: reload under load

| ID | Claim | Source | Label | Evidence | Last verified |
|---|---|---|---|---|---|
| C220 | In 12 runs (47,000+ connections) of a group-list change and graceful reload under load, no connection failed on nginx or HAProxy, in either direction. | docs/experiments/06-reload-under-load.md | MEASURED | `docs/experiments/evidence/exp6/results.json` | 2026-12-10 |
| C221 | After the reload, new connections got the new group; none that started more than 500 ms later got the old group. | docs/experiments/06-reload-under-load.md | MEASURED | `docs/experiments/evidence/exp6/summary.md` | 2026-12-10 |
| C222 | nginx served both the old and the new group for 82 to 95 ms after the signal; HAProxy had no overlap and a 7 to 9 ms gap. | docs/experiments/06-reload-under-load.md | MEASURED | `docs/experiments/evidence/exp6/summary.md` | 2026-12-10 |
| C223 | Connections already open at the reload, and sessions resumed after it, keep or change their group. | docs/experiments/06-reload-under-load.md | UNVERIFIED | Not tested; only new connections were measured. | 2026-12-10 |

## Experiment 7: ClientHello size

| ID | Claim | Source | Label | Evidence | Last verified |
|---|---|---|---|---|---|
| C230 | ClientHello sizes on the wire: 260 B (X25519 share), 1,444 B (hybrid share), 1,480 B (hybrid + X25519), 1,484 B (`browser-like`), 4,406 B (four shares). | docs/experiments/07-clienthello-size.md | MEASURED | `docs/experiments/evidence/exp7/summary.md` | 2026-12-10 |
| C231 | nginx and HAProxy completed 60/60 handshakes across the five profiles and both paths, with `X25519MLKEM768` and an HRR only for the X25519-only share. | docs/experiments/07-clienthello-size.md | MEASURED | `docs/experiments/evidence/exp7/results.json` | 2026-12-10 |
| C232 | At loopback MTU 1500 with offload off, the 1,444 B hello took 1 segment, the 1,480 B one 2 and the 4,406 B one 4. | docs/experiments/07-clienthello-size.md | MEASURED | `docs/experiments/evidence/exp7/results.json` | 2026-12-10 |
| C233 | One captured Chrome ClientHello (1,995 B) has the groups `X25519MLKEM768`, `X25519`, `secp256r1`, `secp384r1` (plus GREASE) and key shares `X25519MLKEM768` and `X25519`, matching `browser-like`'s groups and real key shares; it is 511 B larger. | docs/experiments/07-clienthello-size.md | MEASURED | `docs/experiments/evidence/exp7/browser/clienthello-decoded.json` | 2026-12-10 |
| C234 | `browser-like` resembles Safari, other versions of Chrome or Firefox, headed browsers, or the TLS fingerprint of any browser. | docs/experiments/07-clienthello-size.md | UNVERIFIED | Chrome 159 and Firefox 162 were captured once each (experiment 9, headless); `browser-like` differs from both in size, suites and extensions. Safari was not captured. | 2026-12-10 |

## Experiment 8: restart and ticket rotation

| ID | Claim | Source | Label | Evidence | Last verified |
|---|---|---|---|---|---|
| C240 | Without an explicit ticket key, a restart makes nginx and HAProxy reject a saved hybrid session (3/3 each); the client falls back to a full handshake with the same group. | docs/experiments/08-restart-and-ticket-rotation.md | MEASURED | `docs/experiments/evidence/exp8/summary.md` | 2026-12-10 |
| C241 | With an explicit ticket key, resumption was accepted after a restart and a reload on both gateways (3/3 each). | docs/experiments/08-restart-and-ticket-rotation.md | MEASURED | `docs/experiments/evidence/exp8/summary.md` | 2026-12-10 |
| C242 | Rotation that keeps the old key accepted the old ticket (3/3 each); dropping it rejected it (3/3 each). | docs/experiments/08-restart-and-ticket-rotation.md | MEASURED | `docs/experiments/evidence/exp8/results.json` | 2026-12-10 |
| C243 | nginx with `ssl_session_cache shared` and implicit keys accepted after a reload (3/3) but not after a restart (0/3). | docs/experiments/08-restart-and-ticket-rotation.md | MEASURED | `docs/experiments/evidence/exp8/summary.md` | 2026-12-10 |
| C244 | HAProxy 3.2.28 refuses a one-key `tls-ticket-keys` file, and in a 3-key file only the second-slot key kept a ticket valid. | docs/experiments/08-restart-and-ticket-rotation.md | MEASURED | `docs/experiments/evidence/exp8/haproxy-key-slots.json` | 2026-12-10 |
| C245 | The nginx shared-cache reload behaviour is because the keys live in the shared memory zone. | docs/experiments/08-restart-and-ticket-rotation.md | INFERRED | Fits the measured reload/restart difference; not checked in nginx's source or docs. | 2026-12-10 |
| C246 | The same applies to a restart onto a new host or a fleet behind a load balancer. | docs/experiments/08-restart-and-ticket-rotation.md | UNVERIFIED | Not tested. | 2026-12-10 |

## Harness checks added from the network experiments

| ID | Claim | Source | Label | Evidence | Last verified |
|---|---|---|---|---|---|
| C250 | Each handshake observation records `client_hello_bytes` (declared length + 9); it matched the captured wire size in 60 of 60 experiment 7 cells. | docs/experiments/07-clienthello-size.md | MEASURED | `tests/unit/test_ticket_finding.py::test_client_hello_size_is_length_plus_nine` | 2026-12-10 |
| C251 | With `--check-ticket-keys` (off by default), a config that terminates TLS and names no ticket key gets a POSSIBLE, low-confidence note `TICKET_KEYS_NOT_PERSISTENT` (SARIF `PQGH103`, note) whose message says the group is unaffected and that it is not a post-quantum regression; explicit keys, tickets off and commented-out keys are handled. | docs/experiments/08-restart-and-ticket-rotation.md | MEASURED | `tests/unit/test_ticket_finding.py::test_the_message_says_the_group_is_unaffected_and_it_is_not_a_pq_regression` | 2026-12-10 |
| C252 | The harness catches middlebox failures with a split or oversized ClientHello. | README.md | UNVERIFIED | Experiment 5 never ran the harness through a middlebox path; the README says it does not claim this. | 2026-12-10 |

## Gate check on the demo bundle and hybrid removal

| ID | Claim | Source | Label | Evidence | Last verified |
|---|---|---|---|---|---|
| C260 | `pqgh gate --policy web-default` exits 0 on the demo bundle (2 of 2 configs negotiate X25519MLKEM768). | docs/experiments/gate-check-demo-and-hybrid-removal.md | MEASURED | `docs/evidence/step4-gate/gate-demo-web-default.txt` | 2026-12-10 |
| C261 | On the demo bundle, `gate` for `fips-hybrid`, `cnsa-kex` and `cnsa-kex-allow-hybrid` exits 2 because the bundle holds no evaluation of them. | docs/experiments/gate-check-demo-and-hybrid-removal.md | MEASURED | `docs/evidence/step4-gate/results.json` | 2026-12-10 |
| C262 | With the hybrid group removed, both gateways negotiated X25519 and `web-default` failed (exit 1); the unchanged configs passed. | docs/experiments/gate-check-demo-and-hybrid-removal.md | MEASURED | `docs/evidence/step4-gate/gate-mutated-web-default.txt` | 2026-12-10 |
| C263 | The gate result generalises beyond the two synthetic demo configs and one mutation. | docs/experiments/gate-check-demo-and-hybrid-removal.md | UNVERIFIED | Not tested; see the limits section of the write-up. | 2026-12-10 |

## Experiment 9: corpus (harness defect found)

| ID | Claim | Source | Label | Evidence | Last verified |
|---|---|---|---|---|---|
| C270 | Before the fix, nginx with `http2 on` made the `tls12-only` profile raise `UnicodeDecodeError` in the harness (3 of 3 runs; the other four profiles 3 of 3 ok) because `s_client` printed a raw HTTP/2 SETTINGS frame. | docs/experiments/09-corpus.md | MEASURED | `docs/experiments/evidence/exp9/surprise-utf8/raw-tls12-only.bin` | 2026-12-10 |
| C271 | Client output that is not valid UTF-8 no longer aborts a run. | CHANGELOG.md | MEASURED | `tests/unit/test_docker_runner.py::test_non_utf8_container_output_is_decoded_with_replacement` | 2026-12-10 |
| C272 | Before the fix, a TLS 1.2 handshake using `AES256-SHA` was recorded as negotiated protocol `SSLv3` (3 of 3 runs) although `s_client` printed `Protocol : TLSv1.2`. | docs/experiments/09-corpus.md | MEASURED | `docs/experiments/evidence/exp9/surprise-sslv3/three-repeats.txt` | 2026-12-10 |
| C273 | The negotiated protocol is now taken from the `Protocol :` line. | CHANGELOG.md | MEASURED | `tests/unit/test_parse_protocol.py::test_a_tls12_handshake_with_an_sslv3_era_cipher_is_reported_as_tls12` | 2026-12-10 |

## Experiment 9: corpus and browser captures

| ID | Claim | Source | Label | Evidence | Last verified |
|---|---|---|---|---|---|
| C280 | Of 15 public configs selected by the written rules, 11 negotiate X25519MLKEM768 with `browser-like`, 2 are TLS 1.2 only (alert 70 for the TLS 1.3-only client), 0 complete on another group, 2 do not start (stable over 3 repeats). | docs/experiments/09-corpus.md | MEASURED | `docs/experiments/evidence/exp9/summary.md` | 2026-12-10 |
| C281 | On the S1 explicit-list configs the `hybrid-deferred` client ends on X25519 with no HelloRetryRequest; on default-group configs it gets an HRR and finishes on X25519MLKEM768 (3 of 3 each, `s1-nginx-modern` and `s2-certbot-default`). | docs/experiments/09-corpus.md | MEASURED | `docs/experiments/evidence/exp9/surprise-deferred-hybrid/three-repeats.txt` | 2026-12-10 |
| C282 | 6 of 15 configs start as obtained, 7 more after allowed edits, 2 never start (HAProxy 3.2.28 rejects `challenge-ready` and `reqadd`). | docs/experiments/09-corpus.md | MEASURED | `docs/experiments/evidence/exp9/attempt-A/results.json` | 2026-12-10 |
| C283 | Four Chrome 159.0.8154.58 ClientHellos (headless, 3 launches) offer groups [GREASE, X25519MLKEM768, X25519, secp256r1, secp384r1] with three key shares (GREASE 1 byte, the hybrid group 1,216 bytes, X25519 32 bytes), 16 cipher suites, TLS 1.3 and 1.2, 1,917 to 2,013 bytes, and four different extension orders. | docs/experiments/09-corpus.md | MEASURED | `docs/experiments/evidence/exp9/browsers/chrome-decoded.json` | 2026-12-10 |
| C284 | `browser-like` matches Chrome's group list and real key shares but not its size, cipher suites, versions, GREASE, extension set or extension order. | docs/experiments/09-corpus.md | MEASURED | `docs/experiments/evidence/exp9/browsers/comparison.md` | 2026-12-10 |
| C285 | Firefox 162.0 from Mozilla's official download: DMG SHA-256 equals Mozilla's published value, the SHA256SUMS signature verifies against Mozilla's release key (key identity not independently checked), and the app is Developer ID signed and notarized by Mozilla Corporation. | docs/experiments/09-corpus.md | MEASURED | `docs/experiments/evidence/exp9/browsers-firefox/install-and-verification.txt` | 2026-12-10 |
| C286 | Replaying the four Chrome hellos, 11 started configs answer with X25519MLKEM768 and no HRR; the two TLS 1.2-only configs answer with a TLS 1.2 ServerHello. Separate verdict source; handshakes not completed. | docs/experiments/09-corpus.md | MEASURED | `docs/experiments/evidence/exp9/replay-results.json` | 2026-12-10 |
| C287 | The corpus result generalises to configs outside this sample, or to the wider internet. | docs/experiments/09-corpus.md | UNVERIFIED | Not tested; the sample is 15 configs chosen by fixed rules. | 2026-12-10 |
| C288 | Safari, other Chrome or Firefox versions, or headed browsers send the same group list and key shares as the captured Chrome 159 and Firefox 162. | docs/experiments/09-corpus.md | UNVERIFIED | Not captured. | 2026-12-10 |
| C289 | Firefox 162.0 (headless, 3 launches, 9 ClientHellos) offers groups [X25519MLKEM768, X25519, secp256r1, secp384r1, secp521r1] with key shares X25519MLKEM768 1,216 B, X25519 32 B, secp256r1 65 B, 15 cipher suites, TLS 1.3 and 1.2, no GREASE, 17 extensions, one extension order and 1,887 bytes in all 9. | docs/experiments/09-corpus.md | MEASURED | `docs/experiments/evidence/exp9/browsers-firefox/firefox-decoded.json` | 2026-12-10 |
| C290 | Replaying the 9 Firefox hellos, 11 started configs answer with X25519MLKEM768 and no HRR; the two TLS 1.2-only configs answer with a TLS 1.2 ServerHello. Separate verdict source; handshakes not completed. | docs/experiments/09-corpus.md | MEASURED | `docs/experiments/evidence/exp9/replay-results-firefox.json` | 2026-12-10 |

## Release preparation

| ID | Claim | Source | Label | Evidence | Last verified |
|---|---|---|---|---|---|
| C291 | `tools/fresh_clone_check.sh` run against the local repository path (commit ea6fd00): clone, `make setup`, `make demo` (23 of 23 checks) and `pqgh gate` with `web-default` (exit 0) all passed in 1 s, 8 s, 7 s and 0 s on one macOS arm64 machine with Docker 28.3.3 and Python 3.15.0. A nonexistent source gives FAIL and exit 1. | tools/fresh_clone_check.sh | MEASURED | `docs/evidence/fresh-clone/run-2026-12-10-local-path.txt` | 2026-12-10 |
| C292 | The fresh-clone check passes on a second machine, from the public GitHub URL, or on Linux. | tools/fresh_clone_check.sh | UNVERIFIED | Not run. The run above used a local path on the author's machine; the images and the pip cache were already present. | 2026-12-10 |
| C293 | What PQ-TLS 0.10.0, QuantumHello, QuantaSeek and Cloudflare's Automatic Key Exchange and Radar check do, as described in the README section "How this differs" and `docs/related-tools.md`. Read from their own documentation on 2026-12-10; none was run. | docs/related-tools.md | INFERRED | `docs/related-tools.md` lists the files read and not read. | 2026-12-10 |
| C294 | The terms `haproxy`, `mutat`, `ssl_ecdh_curve` and `ssl-default-bind` occur 0 times in the files read for the four tools, and 0 repository paths of PQ-TLS (1,005), QuantumHello (50) and QuantaSeek (69) contain `haproxy` or `mutat`. | docs/related-tools.md | MEASURED | `docs/evidence/related-tools/search-counts.txt` | 2026-12-10 |
| C295 | None of these tools lacks a feature that is described only in files not read (source code, other docs pages, translated editions), and the Radar post-quantum page behaves as the Cloudflare blog describes. | docs/related-tools.md | UNVERIFIED | Not read: PQ-TLS source and most docs; QuantumHello and QuantaSeek source; radar.cloudflare.com/post-quantum (HTTP 403). | 2026-12-10 |
| C296 | `ss1738/pq-delivery-gate` on 2026-12-10: public, not archived, Apache-2.0, created and last pushed 2026-12-09, 0 stars, 0 forks, 0 open issues, 0 releases. | docs/pq-delivery-gate-pointer.md | MEASURED | `docs/evidence/old-repo/metadata-2026-12-10.json` | 2026-12-10 |
| C297 | Nobody uses the old repository's Action or `ghcr.io` image, the image is published, and an archived repository still works as an Action. | docs/pq-delivery-gate-pointer.md | UNVERIFIED | Usage is not visible through the public API; the image and the Action were not run; archiving was not tested. | 2026-12-10 |
| C298 | The alerts render on the repository's Security tab as the alerts API describes, and an alert closes when a later upload no longer contains its result. | docs/github-action.md | UNVERIFIED | Only the REST API and job logs were read; the web page was not opened and no second, different upload was made. | 2026-12-10 |
| C299 | The Action's warning that it calculated a different fingerprint is explained by GitHub's algorithm hashing the file text after the anchor line, while ours hashes rule, profile, target and path. GitHub does not overwrite an existing value: the stored SARIF of both uploads carries our values unchanged. A port of GitHub's algorithm (`tools/github_line_hash.py`) reproduces the two values GitHub printed (`1f4b2c304e3e0f3:1`, `dae1cc51fc70457a:1`) from the committed configs. | docs/github-action.md | MEASURED | `docs/evidence/action-run/fingerprint-experiment.txt`, `docs/evidence/action-run/stored-sarif-2365005067.json`, `docs/evidence/action-run/stored-sarif-2365036418.json`, `docs/evidence/action-run/job-log-dispatch.txt` | 2026-12-10 |
| C300 | `tools/corpus_fetch.py` appends `/raw` and treats the page as plain text only when the parsed hostname is `gist.github.com`. Six lookalike URLs (path, suffix host, query, fragment, userinfo, prefix host) do not match. Before the change 15 of the 16 new tests failed: the 6 lookalike-URL behaviour tests because the substring check wrongly added `/raw`, and 9 because `is_gist` did not exist yet. For the 2 linked fetch records in `corpus/INDEX.json` the old and new decisions are identical. | tools/corpus_fetch.py | MEASURED | `tests/unit/test_corpus_fetch.py` | 2026-12-10 |
| C301 | The two CodeQL alerts `py/incomplete-url-substring-sanitization` (`tools/corpus_fetch.py` lines 26 and 31) are closed: after the push of `005a9bb` the alerts API lists both as state `fixed`, fixed_at 2026-12-10T18:01:08Z, and a CodeQL analysis of that commit reported 0 results. | tools/corpus_fetch.py | MEASURED | `docs/evidence/action-run2/alerts-all.json`, `docs/evidence/action-run2/alert-1.json`, `docs/evidence/action-run2/alert-2.json`, `docs/evidence/action-run2/analyses.json` | 2026-12-10 |
| C302 | GitHub's line hash would not tell apart results that ours does: for 4 results (two policies failing on each of two configs, every result anchored at line 1) its algorithm gives 2 distinct fingerprints, ours gives 4. Its value also changes when one comment line is added above line 1 or when text within the next 100 non-space characters changes, and does not change for an edit beyond that window. | docs/policies.md | MEASURED | `docs/evidence/action-run/fingerprint-experiment.txt`, `tests/unit/test_sarif.py::test_the_fingerprint_does_not_depend_on_the_text_of_the_config` | 2026-12-10 |
| C303 | With our fingerprint left unchanged, five uploads of the Action test to `main` (commits `e98c634` twice, `005a9bb`, `c5a8286`, `5bffe02`) each reported 2 results, and the alerts API still lists exactly 2 `PQGH001` alerts (numbers 3 and 4, created 2026-12-10T12:45:13Z, `updated_at` unchanged, one instance each, now at `5bffe02`). No new alert was created by any later upload. | docs/github-action.md | MEASURED | `docs/evidence/action-run2/analyses-pqgh.json`, `docs/evidence/action-run2/alert-3.json`, `docs/evidence/action-run2/alert-4.json`, `docs/evidence/action-run2/alert-3-instances.json`, `docs/evidence/action-run2/alert-4-instances.json`, `docs/evidence/action-run2/alerts-all.json` | 2026-12-10 |
| C304 | On GitHub, two different policies failing on one config stay two separate alerts. | docs/github-action.md | UNVERIFIED | Every upload so far had one policy (`cnsa-kex`) per config. C302 only shows that GitHub's own line hash would not separate them, using a port of its algorithm. | 2026-12-10 |

## Origin-leg TLS and schema reading

| ID | Claim | Source | Label | Evidence | Last verified |
|---|---|---|---|---|---|
| C305 | With a named classical nginx origin, a hybrid nginx edge and a hybrid HAProxy edge both negotiate `X25519MLKEM768` on the client leg, the HTTP response reaches the client, and the origin log reports `X25519`. The harness records `ORIGIN_LEG_NOT_HYBRID` and `CLIENT_HYBRID_ORIGIN_NOT_HYBRID`. | docs/origin-leg.md; README.md | MEASURED | `tests/integration/test_origin_leg.py::test_hybrid_edge_with_classical_origin_records_the_split` | 2026-12-16 |
| C306 | The control origins that allow `X25519MLKEM768` report that group on the origin leg, for nginx and for HAProxy, and do not get `CLIENT_HYBRID_ORIGIN_NOT_HYBRID`. | docs/origin-leg.md | MEASURED | `tests/integration/test_origin_leg.py::test_hybrid_origin_control_can_negotiate_hybrid_on_the_origin_leg`, `tests/integration/test_origin_leg.py::test_haproxy_hybrid_origin_control_records_hybrid_on_the_origin_leg` | 2026-12-16 |
| C307 | An origin-leg run starts the origin with `--network none` and the edge with `--network container:<origin>`. No gateway or client container is given a bridge or host network. | docs/origin-leg.md | MEASURED | `tests/integration/test_origin_leg.py::test_origin_leg_stays_offline` | 2026-12-16 |
| C308 | `report` refuses a bundle whose `schema_version` is not one this harness reads, and exits 2. | docs/schema-policy.md; docs/result-schema.md | MEASURED | `tests/unit/test_results.py::test_report_refuses_an_unknown_schema` | 2026-12-16 |
| C309 | The origin group is taken from the origin log. A log with no group is `ORIGIN_LEG_NOT_OBSERVED`; the origin config is not used as a substitute. | docs/origin-leg.md | MEASURED | `tests/unit/test_verdicts.py::test_a_missing_origin_group_is_not_observed`, `tests/unit/test_origin_log.py::test_later_lines_win_and_a_line_without_a_group_is_not_invented` | 2026-12-16 |
| C310 | The origin-leg result generalises to CDNs, Cloudflare Tunnel, browsers, or a production path. | docs/origin-leg.md | UNVERIFIED | Not tested. The measurement is two local containers, generated OpenSSL clients, and the origin's own log. | 2026-12-16 |
| C311 | The edge-to-origin ClientHello is captured and compared with the origin log. | docs/origin-leg.md | UNVERIFIED | Not implemented. The saved direct origin probe is labelled as not that ClientHello. | 2026-12-16 |
| C312 | A hybrid nginx edge that returns 200 itself, and never contacts a hybrid HAProxy origin, does not get `ORIGIN_LEG_HYBRID` from the harness readiness handshake logged by that origin. | docs/origin-leg.md | MEASURED | `tests/integration/test_origin_leg.py::test_a_non_proxying_edge_does_not_inherit_the_readiness_origin_group` | 2026-12-16 |
| C313 | `http_through_edge` is true only when the client transcript contains a 2xx HTTP status line. | docs/origin-leg.md | MEASURED | `tests/unit/test_origin_log.py::test_http_success_requires_a_2xx_status_line` | 2026-12-16 |
| C314 | On GitHub, CI (`lint-and-unit` and `integration`), CodeQL and the Action test succeeded on `e8d8901`. CI on `695e55c` had failed in `lint-and-unit`, with `integration` skipped. | docs/release-notes-v0.3.0.md | MEASURED | `https://github.com/ss1738/pq-gateway-harness/actions/runs/49891173912`, `https://github.com/ss1738/pq-gateway-harness/actions/runs/49891173876`, `https://github.com/ss1738/pq-gateway-harness/actions/runs/49891173835`, `https://github.com/ss1738/pq-gateway-harness/actions/runs/49889177674` | 2026-12-17 |
