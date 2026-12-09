# Result schema

Every run writes `results/<run-id>/`. `manifest.json` is validated against
[`manifest.schema.json`](../src/pq_gateway_harness/results/manifest.schema.json) before it is written,
and `schema_version` is `1.0`.

```text
results/<run-id>/
  manifest.json      everything below, machine-readable
  summary.md         human-readable report
  configs/           copy of each config as tested
  images/            one JSON per image: digest, versions, TLS library, PQ capability
  mutations/         mutated copies and their unified diffs
  clients/           raw `openssl s_client -trace` output for every probe
  logs/              gateway syntax-check output, gateway logs, harness.jsonl (event log)
  verdicts/          one JSON per config and image
```

## `manifest.json`

| Field | Contents |
|---|---|
| `tool` | name and version |
| `run` | id, start/end UTC, the command line, `offline: true`, `redacted` |
| `host`, `docker` | OS, architecture, Python, Docker client and server versions |
| `client_image` | reference, id, digests, OpenSSL version of the TLS client |
| `images[]` | `ref`, `gateway`, `id`, `repo_digests`, `architecture`, `gateway_version`, `tls_library` `{name, version, evidence}`, `pq_capability` `{capable, evidence, log}` |
| `configs[]` | `id`, `content_id`, `path`, `sha256`, `gateway`, and manifest metadata (`label`, `source`, `license`, `notes`, `port`) |
| `results[]` | one per config and image: `baseline` and `mutations` (below) |
| `summary` | counts and the hybrid-removal metric |
| `commands[]` | every `docker` command run: `argv`, `exit_code`, `duration_s` |

## A result

```text
baseline.start       started, phase (null | precheck | check | start | environment), port,
                     failure {category, summary, hint}, check_log, gateway_log, duration_s
baseline.profiles[]  profile, handshake_ok, tls_version, cipher, negotiated_group,
                     server_hello_group, hybrid_used, classical_fallback, alert, error, alpn,
                     client_offered_groups, client_key_shares, certificate_chain, client_log,
                     command, exit_code
baseline.verdicts    list of verdicts
mutations[]          mutation, description, applied, note, verdict, reason, detected_via,
                     diff_path, config_path, start, profiles
```

`negotiated_group` is the client library's report. `server_hello_group` is the group in the
ServerHello `key_share` (TLS 1.3 only). Group names are canonicalised (`prime256v1` and `P-256` both
become `secp256r1`).

## Verdicts

`CONFIG_VALIDATION_ERROR`, `CONFIG_START_FAILED`, `TEST_ENVIRONMENT_ERROR`,
`PQ_HYBRID_NEGOTIATED`, `PQ_HYBRID_NOT_NEGOTIATED`, `IMAGE_CAPABILITY_MISSING`,
`CLASSICAL_FALLBACK_PRESERVED`, `CLASSICAL_FALLBACK_NOT_PRESERVED`, `CLASSICAL_FALLBACK_NOT_TESTED`, `MUTATION_DETECTED`,
`MUTATION_NOT_DETECTED`, `MUTATION_INVALID`, `BASELINE_NOT_STARTABLE`.

`CLASSICAL_FALLBACK_NOT_PRESERVED` reports a fallback that was observed to fail (the `classical-only`
client connected and its handshake was refused or reset). `CLASSICAL_FALLBACK_NOT_TESTED` is for two
defined cases only: the client matrix has no `classical-only` profile, or that client never reached
the gateway so no TLS exchange occurred. It is never used merely because a classical handshake was
not observed: a refusal is an observation. Fallback is judged on `classical-only` alone.

`IMAGE_CAPABILITY_MISSING` was named `NO_PQ_CAPABILITY_IN_IMAGE` before 0.2; manifests written
before then use the old name.

## Failure categories

`missing_include`, `missing_certificate`, `missing_dhparam`, `missing_lua`, `missing_errorfile`,
`missing_file`, `unknown_directive`, `unsupported_module`, `unix_socket_runtime_dir`,
`unix_socket_permission`, `unrendered_template`, `bind_conflict`, `bind_permission`,
`unresolved_upstream`, `missing_runtime_user`, `tls_library_limitation`, `invalid_directive_usage`,
`no_tls_listener`, `ambiguous_tls_port`, `port_not_listening`, `unclassified`.

The classifier matches the gateway's own error text and always keeps the original line in
`failure.summary`. Anything unrecognised is `unclassified`, never hidden.

## Comparing runs

`pq-gateway-harness diff a b` joins results on the config's SHA-256 and the image reference, then
reports changes in baseline verdicts, per-profile behaviour, mutation verdicts and image content.
