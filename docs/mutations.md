# Mutations

A mutation changes a **copy** of a config. The original is never touched. The mutated text, its
unified diff and its probe results are saved in the bundle.

| Id | What it does | Breaks the config on purpose? | Detected when |
|---|---|---|---|
| `hybrid-removal` | Removes every PQ group from the explicit lists; if there is no list, inserts a classical-only one. | no | A client that negotiated hybrid in the baseline no longer does. |
| `classical-first` | Moves classical groups ahead of the PQ group (inserts such a list if none). | no | Any client profile behaves differently. |
| `no-classical-fallback` | Leaves only the PQ group. | no | Any client profile behaves differently (typically `classical-only` fails). |
| `no-tls13` | Caps the protocol at TLS 1.2 (`ssl_protocols`, `ssl-max-ver`). | no | Any client profile behaves differently. |
| `invalid-group` | Replaces the PQ group with `X25519MLKEM_INVALID`. | yes | The mutated config is rejected. |
| `remove-cert` | Deletes the first certificate reference. | yes | The mutated config is rejected. |
| `unsupported-directive` | Inserts a directive the gateway does not know. | yes | The mutated config is rejected. |

The three "breaking" mutations are controls: they check that a broken config is noticed.

## Names

Canonical IDs are what results record. These aliases are accepted on the command line and resolve to
them, so scripts written from the project brief work:

| Alias | Canonical ID |
|---|---|
| `pq-group-reorder` | `classical-first` |
| `fallback-removal` | `no-classical-fallback` |
| `tls13-removal` | `no-tls13` |
| `hybrid-removal` | `hybrid-removal` (same name) |

## Verdicts

- `MUTATION_DETECTED`: see the table. `detected_via` is `client_behaviour` or `config_start_failed`.
- `MUTATION_NOT_DETECTED`: nothing observable changed. This may be a real blind spot or a gateway that
  ignores the change. See the measured example below.
- `MUTATION_INVALID`: the mutation did not apply (for example `hybrid-removal` on a list with no PQ
  group, or on a baseline with no hybrid) or, for a non-breaking mutation, produced an unstartable
  config.
- `BASELINE_NOT_STARTABLE`: there is no baseline to compare against.

## Group lists and where they live

- nginx: `ssl_ecdh_curve a:b:c;`. If absent the TLS library default applies; on OpenSSL 3.5 that
  includes `X25519MLKEM768`, so a config with no list can still negotiate hybrid.
- HAProxy: `ssl-default-bind-curves a:b:c` in `global`, and `curves a:b:c` on a `bind` line, which
  overrides the default. Mutations handle both.

## Measured: group order does not behave the same on both gateways

With the list reordered classical-first (`X25519:prime256v1:secp384r1:X25519MLKEM768`), on
`nginx:1.29` (OpenSSL 3.5.5) a `browser-like` client still negotiated `X25519MLKEM768`. On
`haproxy:3.2` the same reordering made it negotiate `X25519`. So `classical-first` is
`MUTATION_NOT_DETECTED` on nginx and `MUTATION_DETECTED` on HAProxy for these synthetic configs. This was
measured with one client (OpenSSL 3.5) and should not be read as general nginx behaviour.

## Adding a mutation

1. Subclass `Mutation` in `src/pq_gateway_harness/mutations/catalog.py`: set `id`, `description`,
   `breaks_config`, and implement `apply(gateway, text) -> MutationOutcome`. Use `finish()` so an
   unchanged result is reported as not applied, and `unified_diff` is filled in.
2. Optionally override `detect(baseline, mutated)` if "any behavioural difference" is not the right
   rule.
3. Register it in `MUTATIONS`.
4. Add unit tests in `tests/unit/test_mutations.py` (no Docker needed), and a line here.
