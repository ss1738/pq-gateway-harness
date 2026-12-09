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

## Mutation coverage

> **Coverage is a harness-quality metric, not a security score.** It says how well this harness
> noticed the changes it made. A high number does not mean a config is secure, and a low one does not
> mean it is insecure.

Every run writes `coverage.json` (schema-validated, `results/coverage.schema.json`), a table in
`summary.md`, and a block in the terminal output. `pq-gateway-harness report <run>` prints it for any
bundle, including older ones (it is computed from the manifest), and `diff` lists coverage changes.

For each mutation and each result (config on image) there is one **cell**, in exactly one state:

| State | Meaning | In the denominator? |
|---|---|---|
| `DETECTED` | The mutation applied, the baseline started, and the harness noticed. | yes |
| `NOT_DETECTED` | It applied and could be compared, and nothing observable changed. | yes |
| `NOT_APPLICABLE` | It could not be tested. Never a pass and never a miss. | **no** |

`NOT_APPLICABLE` always carries a reason:

| Reason | When |
|---|---|
| `NOT_APPLIED` | The mutation could not be applied (for example no PQ group in the list to remove). |
| `NO_PQ_TO_LOSE` | `hybrid-removal`, and `classical-first` when it was not detected: the baseline started but negotiated no hybrid group, so there was no PQ group to remove or demote. Never used for the other mutations. A `classical-first` baseline that **did** negotiate hybrid stays `NOT_DETECTED`. |
| `BASELINE_NOT_STARTED` | The baseline did not start, so there is nothing to compare with. |
| `MUTATED_NOT_STARTED` | A mutation that is not meant to break the config produced one that does not start. |
| `NO_OBSERVABLE_BASELINE` | No client profile completed a baseline handshake (for example a TLS 1.2-only config tested with TLS 1.3 clients), so no outcome could change. Applies to non-breaking mutations that were not detected. |
| `SHADOWED` | The change is applied but another setting in the config overrides it (see below), and the harness saw no effect. |

So for `hybrid-removal` the denominator is exactly the configs whose baseline actually negotiated
hybrid. `detection_rate` is `null` (shown as `n/a`), not `0`, when nothing was applicable.

`profile_effects` lists, per config on image and per client profile, whether a mutation **changed the
observed outcome** (handshake result, negotiated group or TLS version), with the before and after. For
the three config-breaking mutations every profile changes via `config_start_failed`. A `NOT_DETECTED`
cell has no changed profile.

Example (13 synthetic configs, nginx 1.29 and HAProxy 3.2, all seven mutations):

```text
MUTATION COVERAGE (harness-quality metric, not a security score)
MUTATION               DETECTED/APPLICABLE  NOT DETECTED  NOT APPLICABLE
classical-first        3/7                  4  6 (5 baseline not started, 1 not applied)
hybrid-removal         6/6                  0  7 (5 baseline not started, 1 not applied, 1 no pq to lose)
invalid-group          7/8                  1  5 (5 baseline not started)
```

### Shadowing: a change must reach the setting in force

A mutation that edits one setting while another one wins would look like "the harness missed it". It
did not miss anything: the config never changed in effect. So:

- Group-list mutations edit **every** existing group list (`ssl_ecdh_curve` in `http` and in every
  `server`; HAProxy `ssl-default-bind-curves` and every `bind ... curves`). Directives are found
  anywhere on a line, not only at its start.
- `invalid-group` puts the invalid name in every list: it replaces the PQ group where there is one and
  prepends the name where there is none. Before this, a config with a `server`-level list and no PQ
  group got an `http`-level insert that the server list overrode, and the cell was `NOT_DETECTED`.
- If the config also uses a setting that overrides the edited one, and the harness saw **no effect**,
  the cell is `NOT_APPLICABLE` with reason `SHADOWED` and the verdict is `MUTATION_INVALID` with a
  `shadowed` field. If the mutation was detected anyway, it stays `DETECTED` (with a `shadow_note`).

Audit of every mutation:

| Mutation | Can be shadowed by | Handled |
|---|---|---|
| `hybrid-removal`, `classical-first`, `no-classical-fallback` | nginx `ssl_conf_command Groups` or `Curves` | `SHADOWED`. **Measured** on nginx 1.29: with `ssl_conf_command Groups X25519MLKEM768:X25519`, removing the group from `ssl_ecdh_curve` changes nothing. |
| `invalid-group` | nothing found. **Measured**: nginx still rejects the invalid name when `ssl_conf_command Groups` is set, because `ssl_ecdh_curve` is parsed first. | edits every list |
| `no-tls13` | nginx `ssl_conf_command Protocol`, `MinProtocol`, `MaxProtocol`, `Options`; a HAProxy bind line that already had `ssl-max-ver TLSv1.3` (the old code skipped it, so the cap survived) | `SHADOWED` for nginx; HAProxy now rewrites the existing value |
| `remove-cert` | a second certificate reference that remains | `SHADOWED` when no effect was seen |
| `unsupported-directive` | nothing: an unknown directive is always parsed | n/a |

The checks are static, on the config text. A directive pulled in through an `include` file that the
harness is not given is not visible, so a shadow from there is still reported as `NOT_DETECTED`.

### Why `classical-first` is mostly `NOT_DETECTED` on nginx

Measured, one client (OpenSSL 3.5.10): which gateway "wins" a group choice depends on server preference.

| Setting | nginx 1.29.8 | HAProxy 3.2.28 |
|---|---|---|
| default | follows the client's order: `classical-first` has no effect (`NOT_DETECTED`) | follows the server's order: `classical-first` changes the result (`DETECTED`) |
| other mode | `ssl_prefer_server_ciphers on`: `DETECTED` | `ssl-default-bind-options prefer-client-ciphers`: `NOT_DETECTED` |

So in the synthetic set the three `NOT_DETECTED` cells (nginx `hybrid-explicit`, `hybrid-default`,
`tls13-only`) are genuine: their baselines negotiated hybrid and reordering did not change that. The
fourth nginx cell (`tls12-only-no-pq`) negotiated no hybrid, so there was no PQ group to demote: it is
`NOT_APPLICABLE` / `NO_PQ_TO_LOSE`. Details and digests: [known-issues.md](known-issues.md).

### `NO_OBSERVABLE_BASELINE`: a mutation that works but cannot be seen

`no-classical-fallback` on the TLS 1.2-only config had no observable effect with the three TLS 1.3
profiles (`pq-only`, `browser-like`, `classical-only`), because none of them can complete a handshake
with a config that only accepts TLS 1.2. **Measured**: adding the `tls12-only` profile, the same
mutation is detected (TLS 1.2 / `X25519` becomes TLS 1.2 / no group). So the mutation was neither a
no-op nor shadowed; the run just had no client that could see it. The reason is `NO_OBSERVABLE_BASELINE`
and the fix is a profile the config accepts. The library default is five profiles (including
`tls12-only`); the project file written by `init` pins three TLS 1.3 profiles, which is where this arose.

## Adding a mutation

1. Subclass `Mutation` in `src/pq_gateway_harness/mutations/catalog.py`: set `id`, `description`,
   `breaks_config`, and implement `apply(gateway, text) -> MutationOutcome`. Use `finish()` so an
   unchanged result is reported as not applied, and `unified_diff` is filled in.
2. Optionally override `detect(baseline, mutated)` if "any behavioural difference" is not the right
   rule.
3. Register it in `MUTATIONS`.
4. Add unit tests in `tests/unit/test_mutations.py` (no Docker needed), and a line here.
