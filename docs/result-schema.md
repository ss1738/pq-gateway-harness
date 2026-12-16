# Result schema

Every run writes `results/<run-id>/`. `manifest.json` is validated against
[`manifest.schema.json`](../src/pq_gateway_harness/results/manifest.schema.json) before it is written,
and `schema_version` is `1.6`. Schema versions:

| Version | Added |
|---|---|
| `1.0` | the original manifest |
| `1.1` | `start.diagnosis`, `environment` and `coverage` summary (`diagnostics/`, `environment.json`, `coverage.json`) |
| `1.2` | `coverage_state` and `coverage_reason` on every mutation record |
| `1.3` | `results[].policy` (policy evaluations and obsolete-group flags), top-level `policies`, and `policies.json`; see [policies.md](policies.md) |
| `1.4` | optional `results[].config_findings` (the `DEFAULT` keyword finding, see [known-issues.md](known-issues.md) section 8), and `hello_retry_request` / `hrr_selected_group` on each handshake observation |
| `1.5` | `client_hello_bytes` on each handshake observation, and the opt-in config finding `TICKET_KEYS_NOT_PERSISTENT` (`--check-ticket-keys`; a resumption-performance note, not a PQ regression; `cve` is null for it); see [experiment 8](experiments/08-restart-and-ticket-rotation.md) |
| `1.6` | optional `baseline.origin_leg` (origin-leg TLS when an origin is named) and origin-leg verdicts; see [origin-leg.md](origin-leg.md) |

The schema accepts all seven, so bundles written by older versions still load, validate, `report`,
`diff` and `verify`. Fields they lack are recomputed where possible (coverage) or absent (diagnosis,
environment). `report` now refuses a bundle whose schema version is not in this list.

```text
results/<run-id>/
  manifest.json      everything below, machine-readable
  summary.md         human-readable report
  configs/           copy of each config as tested
  images/            one JSON per image: digest, versions, TLS library, PQ capability
  mutations/         mutated copies and their unified diffs
  clients/           raw `openssl s_client -trace` output for every probe
  handshakes/        one JSON per handshake: exact offer, observation, explanation, evidence paths
  logs/              gateway syntax-check output, gateway logs, harness.jsonl (event log)
  diagnostics/       one JSON per failed start: category, owner, confidence, evidence
  verdicts/          one JSON per config and image
  policies.json      key-exchange policy results (only when --policy was used)
  coverage.json      mutation coverage (a harness-quality metric, not a security score)
  environment.json   where the bundle came from: harness commit, host, Docker, image digests
```

## `manifest.json`

| Field | Contents |
|---|---|
| `tool` | name and version |
| `run` | id, start/end UTC, the command line, `offline: true`, `redacted` |
| `host`, `docker` | OS, architecture, Python, Docker client and server versions |
| `client_image` | reference, id, digests, OpenSSL version of the TLS client |
| `images[]` | `ref`, `gateway`, `id`, `repo_digests`, `architecture`, `gateway_version`, `tls_library` `{name, version, evidence}`, `pq_capability` `{capable, evidence, log}` |
| `configs[]` | `id`, `content_id`, `path`, `sha256`, `gateway`, and manifest metadata (`label`, `source`, `license`, `notes`, `port`); optional `origin` `{path, sha256, gateway, port, image}` |
| `results[]` | one per config and image: `baseline` and `mutations` (below) |
| `summary` | counts and the hybrid-removal metric |
| `commands[]` | every `docker` command run: `argv`, `exit_code`, `duration_s` |

## A result

```text
baseline.start       started, phase (null | precheck | check | start | environment), port,
                     failure {category, summary, hint}, check_log, gateway_log, duration_s
baseline.profiles[]  (per handshake; also in handshakes/*.json)
                     client_profile {profile_id, profile_version, source, tls_versions, groups,
                     key_shares, argv}, offer_verified, offer_problems, explanation, supports,
                     handshake_record, client_offered_versions, offers_pq, profile, handshake_ok,
                     tls_version, cipher, negotiated_group,
                     server_hello_group, hybrid_used, classical_fallback, alert, error, alpn,
                     client_offered_groups, client_key_shares, certificate_chain, client_log,
                     command, exit_code
baseline.origin_leg  only when an origin was named: origin log path, origin_group, client_group,
                     split, http_through_edge, and the direct origin probe note
baseline.verdicts    list of verdicts
mutations[]          mutation, description, applied, note, verdict, reason, detected_via,
                     diff_path, config_path, start, profiles
```

`negotiated_group` is the client library's report. `server_hello_group` is the group in the
ServerHello `key_share` (TLS 1.3 only). Group names are canonicalised (`prime256v1` and `P-256` both
become `secp256r1`).

## Verdicts

Run-level verdicts are decided in `results/verdicts.py` from observed handshakes. Each baseline result
lists one or more; `verdict_details` records why.

### Start and environment

| Verdict | Means | Does not mean |
|---|---|---|
| `CONFIG_VALIDATION_ERROR` | A pre-check (unrendered template, no unambiguous TLS port) or the gateway's own syntax check (`nginx -t`, `haproxy -c`) rejected the config. `start.failure` has the root-cause category and the exact line. | The config is wrong in production: it may need files or modules the test did not have. |
| `CONFIG_START_FAILED` | The syntax check passed but the gateway exited or never listened. | |
| `TEST_ENVIRONMENT_ERROR` | The harness or Docker failed before a verdict was possible. | Anything about the config. |
| `IMAGE_CAPABILITY_MISSING` | The capability probe showed this image's gateway and TLS library cannot negotiate `X25519MLKEM768`, and either the config was rejected for that reason, or no hybrid was negotiated. Named `NO_PQ_CAPABILITY_IN_IMAGE` before 0.2. | The config is at fault. A correct config on this image still cannot do hybrid. |

### Post-quantum

| Verdict | Means |
|---|---|
| `PQ_HYBRID_NEGOTIATED` | At least one client **completed a handshake whose negotiated group is a hybrid group** (observed, not inferred from config). `verdict_details.hybrid_profiles` names the clients. |
| `PQ_HYBRID_NOT_NEGOTIATED` | The config started, the image is not known to be incapable, at least one profile offered a hybrid group, and none ended with one. A config that merely contains a PQ group never earns `PQ_HYBRID_NEGOTIATED`. |

If no profile that offers a hybrid group ran, no PQ verdict is issued.

### Classical fallback

Judged on the `classical-only` profile alone.

| Verdict | Means |
|---|---|
| `CLASSICAL_FALLBACK_PRESERVED` | `classical-only` completed a handshake. |
| `CLASSICAL_FALLBACK_NOT_PRESERVED` | `classical-only` reached the gateway and its handshake failed (alert, or closed without completing). An observed failure. |
| `CLASSICAL_FALLBACK_NOT_TESTED` | There was no `classical-only` profile in the client matrix, or that client never reached the gateway so no TLS exchange occurred. Never used merely because a classical handshake was not seen. `verdict_details.classical_fallback_reason` says which. |

### Origin leg

Issued only when an origin was configured. See [origin-leg.md](origin-leg.md).

| Verdict | Means |
|---|---|
| `ORIGIN_START_FAILED` | The origin did not start, so the origin leg was not tested. |
| `ORIGIN_LEG_HYBRID` | The origin log reported a hybrid group. |
| `ORIGIN_LEG_NOT_HYBRID` | The origin log reported a classical group. |
| `ORIGIN_LEG_NOT_OBSERVED` | The origin started, but its log had no negotiated group. The origin config was not used as a substitute. |
| `CLIENT_HYBRID_ORIGIN_NOT_HYBRID` | The client handshake was hybrid and the origin log reported a classical group. |

### Mutations

| Verdict | Means |
|---|---|
| `MUTATION_DETECTED` | The change produced the defined observable effect (`detected_via`: `client_behaviour`, or `config_start_failed` for the controls that are meant to break the config). |
| `MUTATION_NOT_DETECTED` | No observable difference. **Never read this as "the config is secure"**: it can be a real blind spot, or the gateway ignores the change (nginx follows client group order). |
| `MUTATION_INVALID` | The mutation did not apply, or the baseline had nothing for it to change (for `hybrid-removal`: no hybrid negotiated in the baseline), or a non-breaking mutation produced an unstartable config. Counted separately, never as a missed detection. |
| `BASELINE_NOT_STARTABLE` | The baseline did not start, so there is nothing to compare against. |

### Not a verdict: per-handshake `supports`

Each handshake record carries `supports`, the verdicts that single handshake is evidence for. It is
evidence for the run-level verdict, not the verdict itself. See [client-profiles.md](client-profiles.md).

`CLASSICAL_FALLBACK_NOT_PRESERVED` and `CLASSICAL_FALLBACK_NOT_TESTED` extend the original vocabulary:
losing fallback and not testing it are reported as separate facts. Manifests written before 0.2 use
`NO_PQ_CAPABILITY_IN_IMAGE` for what is now `IMAGE_CAPABILITY_MISSING`.

## Verdict versus coverage state

Every mutation record carries both, and they answer different questions:

- **`verdict`** (`MUTATION_DETECTED`, `MUTATION_NOT_DETECTED`, `MUTATION_INVALID`,
  `BASELINE_NOT_STARTABLE`) is **what was observed**. It is never rewritten to fit the metric.
- **`coverage_state`** (`DETECTED`, `NOT_DETECTED`, `NOT_APPLICABLE`) is **whether the cell counts
  toward the harness-quality metric**, and `coverage_reason` says why when it is `NOT_APPLICABLE`.

They usually agree, and differ where an observation is not a fair test. Example: `classical-first` on a
config whose baseline negotiated no hybrid has verdict `MUTATION_NOT_DETECTED` (nothing changed, which
is true) and `coverage_state` `NOT_APPLICABLE` / `NO_PQ_TO_LOSE` (there was no PQ group to demote, so it
is not a miss). Likewise `NO_OBSERVABLE_BASELINE` keeps verdict `MUTATION_NOT_DETECTED`. `NO_PQ_TO_LOSE`
for `hybrid-removal` and `SHADOWED` already had verdict `MUTATION_INVALID`, because there the mutation
itself was not a valid test.

`coverage.json` is built from the recorded fields (`derived_from: "manifest"`). For a bundle that lacks
them it is recomputed from the observations (`recomputed`; `mixed` if some records have them).
`pq-gateway-harness verify <run>` checks that `coverage.json` and the manifest agree.

## Coverage (`coverage.json`)

A harness-quality metric, not a security score. Schema: `src/pq_gateway_harness/results/coverage.schema.json`
(`coverage_schema_version` `1.0`). The manifest has `coverage: {file, label, totals}`.

- `totals` and `mutations[]`: `cells`, `applicable`, `detected`, `not_detected`, `not_applicable`,
  `not_applicable_by_reason`, `detection_rate` (`null` when nothing was applicable).
- `cells[]`: `config_id`, `config_sha256`, `image_ref`, `mutation`, `state` (`DETECTED`, `NOT_DETECTED`,
  `NOT_APPLICABLE`), `not_applicable_reason` (`NOT_APPLIED`, `NO_PQ_TO_LOSE`, `BASELINE_NOT_STARTED`,
  `MUTATED_NOT_STARTED`, `SHADOWED`, `NO_OBSERVABLE_BASELINE`, `OTHER`, or null), `detail`.
- `profile_effects[]`: `config_id`, `image_ref`, `mutation`, `profile`, `changed`, `via`
  (`client_behaviour` or `config_start_failed`), `baseline`, `mutated`.

See [mutations.md](mutations.md#mutation-coverage) for the rules. Bundles written before this release
have no `coverage.json`; `report` and `diff` compute it from the manifest.

## Diagnosis and provenance (schema 1.1)

`start.diagnosis` (null when the config started) has `category`, `pattern_category` (the classifier's lower-case name), `owner` (`CONFIG`, `PACKAGING_DIVERGENCE`, `ENVIRONMENT`, `TLS_LIBRARY`, `UNKNOWN`), `confidence`,
`confidence_reason`, `subject`, `explanation`, `suggested_action`, `expected_in_official_image`
(`status` yes, no, unknown or not_applicable), `error_lines` (with log line numbers), `location`
(file, line, directive, text, `source`), `verified`, `evidence`, `measured` (one human line per measurement used), `stderr_path` and `path` to
`diagnostics/<key>.json`. Mutated runs that fail carry one too. Schema 1.0 manifests have no
diagnosis and still validate. See [diagnostics.md](diagnostics.md).

`environment` (also `environment.json`) lists a reason for every null in `null_reasons`. It records: harness version, git commit, `dirty` and
`diff_sha256` (null outside a git checkout, never guessed), UTC timestamp, host OS, release, kernel,
arch, Python, Docker client and server version and storage driver, the client image, each gateway
image's digest, version, TLS library and build flags, client profile ids and versions, the mutation
ids with a SHA-256 of the catalog source, and the result schema version.

When the diagnosis is `LOW`, `verdict_details.uncertainty` says so and no capability verdict is added.

### One category, and its alias

`pattern_category` is the **canonical** category: the classifier's lower-case name
(`missing_errorfile`, `unknown_directive`, ..., `unclassified`). It is what the terminal output
shows and what `start.failure.category` has always held, so schema 1.0 bundles and 1.1 bundles agree.

`category` (upper case, for example `MISSING_ERRORFILE`) is a **derived alias**, kept so that tools
reading the first 1.1 manifests keep working. It is computed from `pattern_category` and the evidence
and carries no information of its own except where the evidence refines the name:

| `pattern_category` | `category` |
|---|---|
| `unclassified` | `UNKNOWN_STARTUP_FAILURE` |
| a file category whose path could not be read from the gateway's message | `UNKNOWN_STARTUP_FAILURE` |
| `tls_library_limitation` where the rejected name is not a known group (a typo) | `CONFIG_ERROR` (owner `CONFIG`) |
| `tls_library_limitation` where a capability probe shows the image can negotiate the group | `UNKNOWN_STARTUP_FAILURE` (owner `UNKNOWN`, LOW) |

Read `pattern_category` and `owner`; do not branch on `category`. A schema 1.0 bundle has neither
`diagnosis` nor `environment`; it validates, and `report` and `diff` read it unchanged.

## Failure categories (pattern layer)

`missing_include`, `missing_certificate`, `missing_dhparam`, `missing_lua`, `missing_errorfile`,
`missing_file`, `unknown_directive`, `unsupported_module`, `unix_socket_runtime_dir`,
`unix_socket_permission`, `unrendered_template`, `bind_conflict`, `bind_permission`,
`unresolved_upstream`, `missing_runtime_user`, `tls_library_limitation`, `invalid_directive_usage`,
`no_tls_listener`, `ambiguous_tls_port`, `port_not_listening`, `unclassified`.

These lower-case categories are the first stage; `diagnosis.category` is the reported one. The classifier matches the gateway's own error text and always keeps the original line in
`failure.summary`. Anything unrecognised is `unclassified`, never hidden.

## Comparing runs

`pq-gateway-harness diff a b` joins results on the config's SHA-256 and the image reference, then
reports changes in baseline verdicts, per-profile behaviour, mutation verdicts and image content.
