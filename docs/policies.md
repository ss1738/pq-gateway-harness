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
| `cnsa-kex` (v2) | `cnsa-kex-offer` | pure `MLKEM1024` only | nginx 1.29 and HAProxy 3.2 |
| `cnsa-kex-allow-hybrid` | `cnsa-kex-offer` | `MLKEM1024` or `SecP384r1MLKEM1024` | nginx 1.29 and HAProxy 3.2 |

`pq-gateway-harness policies -v` lists them. The two `*-offer` profiles are generated offers that put
the policy's preferred groups first, then a 768-class hybrid and classical groups. They exist so a
gateway that settles for something weaker shows up as that group, not as a silent failure:

- `fips-hybrid-offer`: `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`, `X25519MLKEM768`, `secp256r1`, `secp384r1`.
- `cnsa-kex-offer`: `MLKEM1024`, `SecP384r1MLKEM1024`, `X25519MLKEM768`, `SecP256r1MLKEM768`, `secp384r1`.

**`cnsa-kex` is strict; `cnsa-kex-allow-hybrid` is not.** `cnsa-kex` (version 2) matches only an observed
pure `MLKEM1024` exchange. A `SecP384r1MLKEM1024` handshake does not match it, and the reason says so
(`ML-KEM-1024 was used, but not in a form this policy accepts`). `cnsa-kex-allow-hybrid` also accepts
`SecP384r1MLKEM1024`. Version 1 of `cnsa-kex` accepted both; comparing a run against a baseline recorded
with it reports the version change. Every result says which kind was seen:
`negotiated MLKEM1024 (pure ML-KEM-1024)` or `negotiated SecP384r1MLKEM1024 (hybrid P-384 + ML-KEM-1024)`,
and the terminal and `summary.md` count them per policy (`cnsa-kex saw: pure ML-KEM-1024 x2, ...`).

### What the sources say

**These policies describe key-exchange parameters. They are not compliance claims**: nothing here says a
deployment meets, or does not meet, any NSA requirement.

The NSA's CNSA 2.0 FAQ ([CSI_CNSA_2.0_FAQ_.PDF](https://media.defense.gov/2022/Sep/07/2003071836/-1/-1/1/CSI_CNSA_2.0_FAQ_.PDF))
says:

> NSA has confidence in CNSA 2.0 algorithms and will not require NSS developers to use hybrid certified
> products for security purposes.

> Do not use a hybrid or other non-standardized QR solution on NSS mission systems except for those
> exceptions NSA specifically recommends to meet standardization or interoperability requirements.

- The exception the FAQ names is IKEv2.
- `draft-becker-cnsa2-tls-profile-06` (published 30 October 2026, Intended Status: Informational) is an
  individual Internet-Draft by A. Becker and M. Jenkins, whose affiliation is given as NSA-CCSS. It says of
  itself that it "is not an IETF standard, and has not been shown to have IETF community consensus". It
  specifies pure ML-KEM-1024 (`0x0202`) for TLS, says a CNSA TLS server must select it when offered, and
  says a server must not accept any other algorithm for a CNSA connection. It does not mention hybrid groups.
- The December advisory's RFC 10024 hybrid wording was **not read directly**. This repository makes no
  claim about what it says.

What the policies do with this:

- `cnsa-kex` (version 2) matches only a pure `MLKEM1024` exchange, which is what the draft specifies.
- `cnsa-kex-allow-hybrid` also accepts `SecP384r1MLKEM1024` as **a reading of the key-exchange
  parameters**: the handshake performed an ML-KEM-1024 exchange combined with P-384. It is for people who hold
  that reading, or who need to see what a hybrid-preferring gateway does. It says which kind was seen.
- A `DOES_NOT_MATCH` or `MATCHES` from either is one observed handshake from one generated client. Read the
  sources above before relying on either policy for any decision.

**`cnsa-kex` and 768.** A result that negotiated only a 768-class group does not match, and the reason
says so: `negotiated X25519MLKEM768 (hybrid X25519 + ML-KEM-768), not one of MLKEM1024; this policy needs
ML-KEM-1024, got ML-KEM-768`.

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
live test: that path is covered by unit tests on a constructed handshake record only. **The 0x6399 check
is tested live only on the config-text path**: a real nginx 1.29 start with the group in `ssl_ecdh_curve`
(refused by the gateway, flag still raised). No live handshake has produced a server selecting it.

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

## Gating CI on a policy

A policy that stops matching is a regression, the same as a lost hybrid handshake.

```bash
# fail the run if any config does not match cnsa-kex
pq-gateway-harness run ./configs --policy cnsa-kex --fail-on policy:cnsa-kex:does-not-match

# fail if a config that matched web-default in the known-good run no longer does
pq-gateway-harness run ./configs --policy web-default --baseline baselines/known-good

pq-gateway-harness diff results/<run-a> results/<run-b>   # exit 1 on a policy regression
```

- `--fail-on policy:<policy-id>:<state>`, with state `matches`, `does-not-match` or `not-evaluated`. It
  can sit beside ordinary verdicts: `--fail-on MUTATION_NOT_DETECTED --fail-on policy:cnsa-kex:does-not-match`.
  The policy must also be selected with `--policy`, otherwise the gate could never fire and would pass
  silently: that is an error (exit 2) raised before any container starts. So is a malformed gate or an
  unknown policy id.
- `--baseline` and `diff` treat `MATCHES` to `DOES_NOT_MATCH` as a regression. `DOES_NOT_MATCH` to
  `MATCHES` is an improvement. A change that leaves nothing observed (`NOT_EVALUATED`, or a policy not run
  this time) is reported as information, not a regression; a config that stops starting is already a
  regression for its own reason. If the policy file's `version` changed between the runs, the finding says so.
- `run --baseline` pairs configs by explicit id or file name, so an edited config is compared with its
  earlier self. `diff` matches by content hash for everything else, so an edited config shows as present
  in only one run; policy changes are still paired by the same id or file name and reported as
  "config edited between the runs".
- `diff` exits 1 on a policy regression even without `--fail-on-change`; other changes still need that flag.
- The demo checks the same code path: after `hybrid-removal`, the mutated handshakes are re-judged and
  `run --baseline`'s comparison must flag `web-default` as a regression.

## Judging a saved bundle: `gate`

```bash
pqgh gate results/<run-id> --policy cnsa-kex          # or: pq-gateway-harness gate ...
```

`gate` reads a bundle that was already produced; it starts nothing. It prints one line per target (a config
on an image) and client profile, with the observed group, the policy and the reason, then a summary line.

| Exit | Meaning |
|---|---|
| `0` | every target's observed handshake matches the policy |
| `1` | at least one observed handshake does not match |
| `2` | evidence is missing or invalid, so the gate cannot decide |

Exit `2` covers: the policy is unknown, or the bundle holds no evaluation of it (the run did not use
`--policy`); the baseline did not start; the client profile was not run; the ClientHello was not verified
against the offer; a handshake record the manifest names is not in the bundle; the manifest does not match
its schema or cannot be read; the bundle is schema 1.2 or older, which predates policy evaluation; or the
bundle has no results. **Missing evidence never exits 0**, and `2` outranks `1`: if any evidence cannot be
trusted the gate does not report a clean pass or a clean fail, though the failing lines are still printed.

A policy describes the key-exchange parameters of an observed handshake and nothing else. A `PASS` line is
not a statement that the deployment meets any requirement, and a `FAIL` line is not a statement that it
does not.

### SARIF output

`pqgh gate <bundle> --policy <id> --format sarif [--output FILE]` writes a SARIF 2.1.0 log instead of the text
lines; the exit code is the same. `pqgh report <run> --format sarif` writes the config findings alone.

| Rule | Meaning | Level |
|---|---|---|
| `PQGH001` | an observed handshake does not match the policy | `error` |
| `PQGH002` | evidence missing or invalid, the gate cannot decide | `error` |
| `PQGH101` | `DEFAULT` keyword finding, state `POSSIBLE` | `note` |
| `PQGH102` | `DEFAULT` keyword finding, state `OBSERVED` | `warning` |

Passing lines and `NOT_EXHIBITED` findings produce no result; their counts are in the run's `properties`.
Each result's `properties` carry the config SHA-256, the image digest, the profile, the observed group and the
bundle-relative evidence path.

**Locations.** GitHub code scanning shows a result only if it has a location, reads relative paths from the
repository root, and needs the path to stay the same between runs (checked against GitHub's "SARIF support for
code scanning" page on 2026-12-10). So every result has exactly one `physicalLocation` with a repo-relative
`uri`, resolved in this order for the config the result is about:

1. `--config-root DIR`: the config file found under `DIR`, a path relative to the repository root. The file
   is found by its recorded path, or by its file name when that name is unique under `DIR`. Use this in CI; the
   path is the same every run.
2. the config copy inside the bundle, when the bundle sits inside the repository. Its path contains the run
   id (`results/<run-id>/configs/...`), so GitHub will treat each run's alert as a new one. Prefer `--config-root`.
3. `--location-uri FILE`: one repo-relative file you name, used for everything left over. A result that is
   about no config (for example a policy the bundle never evaluated) can only be placed this way.

If a result cannot be placed, the command writes no SARIF, prints why on stderr and exits `2`. A result
with no location would not display on GitHub, and silently emitting one would hide a failure.
The region is the config line when the config is known to have that line and the file's SHA-256 still equals
the hash the run recorded; otherwise `startLine` is `1`. A line is never guessed.

**Fingerprint.** Each result has `partialFingerprints.primaryLocationLineHash`, the only fingerprint key,
written as `<32 hex>:<n>` like GitHub's own example. The hash covers the rule, the profile, the target
(`config@image#policy`) and the config path (for the bundle copy, the path inside the bundle, not the run
directory). Nothing that changes between runs goes in: no time, run id or bundle path. `n` counts identical
hashes within one run.

**The Action prints a warning about it, and that is expected.** `github/codeql-action/upload-sarif` computes its own
`primaryLocationLineHash` from the file text after the anchor line, never overwrites a value that is already there, and
warns when the two differ. GitHub stored ours on both uploads. We keep ours on purpose: every result here is
anchored at line 1 of a whole config, so GitHub's hash would give the same value to two policies failing on one config
(2 distinct values for 4 results in the local experiment, ours gives 4) and would change whenever the config text near
the top changes. Evidence: [evidence/action-run/fingerprint-experiment.txt](evidence/action-run/fingerprint-experiment.txt).

The log is validated in the tests against the official schema vendored at
`tests/vendor/sarif-schema-2.1.0.json` (source and fetch date in `SARIF-SOURCE.md`). **GitHub accepted
an upload of it from CI on 2026-12-10**; what was and was not checked is in [github-action.md](github-action.md).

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
- Policy gates read baseline handshakes. A mutation is not evaluated by a policy in a real run; only the demo
  re-judges the mutated handshakes, to check the gate.
