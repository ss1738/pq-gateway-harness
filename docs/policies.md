# Key-exchange policies

A policy names the key-exchange group a given client profile must have negotiated, and `run` and
`report` check each config's **observed baseline handshake** against it.

**What a result means.** `MATCHES` reads "observed handshake matches the key-exchange parameters of
`<policy>`". That is all. It says one generated client, in one run, against one image, negotiated one
of the listed groups. It is not a statement that a config or a deployment is compliant with, certified
for, or approved under any standard, profile or regulation, and the harness never says so. Neither the
policy names nor the group lists are an authoritative reading of anything: they are parameters you can
read in the YAML file, disagree with, and change.

## The policies

| Policy | Client profile judged | Matches when it negotiated | Measured on |
|---|---|---|---|
| `web-default` | `browser-like` | `X25519MLKEM768` | nginx 1.29 and HAProxy 3.2 |
| `fips-hybrid` | `fips-hybrid-offer` | `SecP256r1MLKEM768` or `SecP384r1MLKEM1024` | nginx 1.29 and HAProxy 3.2 |
| `cnsa-kex` | `cnsa-kex-offer` | `MLKEM1024` or `SecP384r1MLKEM1024` | nginx 1.29 and HAProxy 3.2 |

`pq-gateway-harness policies -v` lists them. The two `*-offer` profiles are generated offers that put
the policy's preferred groups first, then a 768-class hybrid and classical groups. They exist so a
gateway that settles for something weaker shows up as that group, not as a silent failure:

- `fips-hybrid-offer`: `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`, `X25519MLKEM768`, `secp256r1`, `secp384r1`.
- `cnsa-kex-offer`: `MLKEM1024`, `SecP384r1MLKEM1024`, `X25519MLKEM768`, `SecP256r1MLKEM768`, `secp384r1`.

**`cnsa-kex` and 768.** A result that negotiated only a 768-class group does not match, and the reason
says so: `negotiated X25519MLKEM768, not one of MLKEM1024, SecP384r1MLKEM1024; this policy needs
ML-KEM-1024, got ML-KEM-768`. `SecP384r1MLKEM1024` is accepted because it performs an ML-KEM-1024 key
exchange (combined with P-384). That is a reading, not a finding of fact: if you want pure `MLKEM1024`
only, copy the policy and remove it from `accept_groups`.

## Verdicts

| State | Meaning |
|---|---|
| `MATCHES` | The judged client completed a verified handshake and negotiated an accepted group. |
| `DOES_NOT_MATCH` | It handshook with another group (the reason names it), or the handshake failed (the reason gives the alert). |
| `NOT_EVALUATED` | Nothing could be observed: `BASELINE_NOT_STARTED`, `PROFILE_NOT_RUN`, or `OFFER_NOT_VERIFIED` (the ClientHello did not carry the declared offer, so the handshake is not trusted). Never counted as a match or a miss. |

Only the baseline run is read. Mutated runs never feed a policy.

## Obsolete draft groups

`X25519Kyber768Draft00` (0x6399) and `SecP256r1Kyber768Draft00` (0x639A) were pre-standard hybrids.
Two separate flags:

- **configured**: the config text lists one in a group list (`ssl_ecdh_curve`, `ssl_conf_command
  Groups|Curves`, `ssl-default-bind-curves`, a `bind ... curves`). `position: first` means the server
  prefers it (reported as "prefers"); `later` means it is only listed. This reads text, so it is raised
  even when the config does not start.
- **observed**: a baseline handshake's negotiated group or ServerHello `key_share` was one of them.

Measured on 2026-12-10: nginx 1.29 (OpenSSL 3.5.5) refuses to start with `X25519Kyber768Draft00` in
`ssl_ecdh_curve`, so on that image the configured flag appears on a config that never serves it. The
client image cannot offer these groups (`docs/known-issues.md` section 7), so the observed flag has no
live test: it is covered by unit tests on a constructed handshake record.

## Using them

```bash
pq-gateway-harness run ./configs --image nginx:1.29 --image haproxy:3.2 \
    --policy web-default --policy fips-hybrid --policy cnsa-kex
pq-gateway-harness policies -v
```

A policy needs its client profile. If the client matrix does not include it, `run` adds it, prints
`note: also ran client profile(s) ...`, and records `policies.profiles_added` in the manifest. Extra
profiles also run under any mutation, which can change what a mutation detects, so a coverage table from a
run with policies is not directly comparable with one without.

In `.pq-gateway-harness.yaml`: `policies: [web-default]` and `policy_dirs: [./policies]`.

## Writing your own

```yaml
schema_version: 1
id: my-policy            # lower-case kebab-case; may not reuse a built-in id
version: 1
description: What the policy asks, in one line.
profiles: [browser-like] # client profile ids; a handshake from any of them can match
accept_groups: [X25519MLKEM768]
```

Put it in a directory and pass `--policies-dir`. Unknown keys, duplicates, and obsolete draft groups in
`accept_groups` are rejected.

## Where results are stored

- `manifest.json`: `results[].policy.evaluations[]` (state, reason, the observed handshake) and
  `results[].policy.obsolete_groups`; top-level `policies` (definitions, totals, `profiles_added`).
  Schema version `1.3`.
- `policies.json`: the same, flattened, schema-validated (`policies.schema.json`).
- `summary.md` and the terminal: a "Policy results" section ending with "These results describe one
  observed handshake each. They are not an assessment against any standard."
- `verify` checks that `policies.json` equals what the manifest's evaluations add up to, and that each
  recorded state follows from the handshake in the same record.

Bundles from before 1.3 have no policy block; they load, validate and report as usual, with no policy section.

## Not covered

- Policies judge the first server reply only: no certificates, signatures, authentication or QUIC.
- Group names and the "ML-KEM-1024" reading are the harness's own; check them against the document you care about.
- `diff` does not compare policy results yet.
