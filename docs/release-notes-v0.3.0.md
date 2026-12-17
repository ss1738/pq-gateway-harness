# PQ Gateway Harness v0.3.0: release notes (prepared, not released)

**Status.** These notes were written on 2026-12-10 for a release that has not happened: no `v0.3.0` tag exists and no
GitHub release exists. The commits up to `e98c634` were pushed to `main` on 2026-12-10. Origin-leg TLS was pushed to `main` on
2026-12-16 UTC. On 2026-12-17 UTC `main` was at `943ef08`, before the commit that corrected this paragraph; not tagged,
no GitHub release.
The version string in the tree is `0.3.0`. The only tagged release is `v0.2.0`.

Labels: **MEASURED** means a command was run and its output is saved; **INFERRED** means read or derived, not run;
**UNVERIFIED** means not tested.

## What is new since v0.2.0

- **`gate` command (also `pqgh`).** Judges a saved bundle against named key-exchange policies. Exit 0 pass, 1 policy
  mismatch, 2 evidence missing or invalid; missing evidence never exits 0. Policies (`web-default`, `fips-hybrid`,
  `cnsa-kex`, `cnsa-kex-allow-hybrid`) describe observed handshake parameters only. They are not statements of
  compliance. See [policies.md](policies.md).
- **SARIF 2.1.0 output** for `gate` and `report` (rules `PQGH001`, `PQGH002`, `PQGH101`, `PQGH102`, `PQGH103`),
  validated in the tests against the official schema. One repository-relative location per result.
- **A composite GitHub Action** (`action.yml`) and a test workflow. The test workflow has run on GitHub and succeeded;
  the Security tab page and alert closing are UNVERIFIED (C298, below).
- **Client profiles** `hybrid-deferred`, one profile per hybrid group, and the policy offer profiles. HelloRetryRequest
  is recorded per handshake, and so is the size of the first ClientHello.
- **Config findings.** `DEFAULT_KEYWORD_IN_GROUP_LIST`, and an opt-in `TICKET_KEYS_NOT_PERSISTENT`
  (`--check-ticket-keys`) that says the negotiated group is unaffected and is a resumption-performance note.
- **Experiments 1 to 9** ([docs/experiments/](experiments/)), each with raw evidence: the `DEFAULT` keyword issue, the
  HelloRetryRequest path, resumption, a hybrid edge in front of a classical origin, a ClientHello split across TCP
  segments, group-list changes under load, ClientHello size, restart and ticket-key rotation, and the corpus study.
- **Corpus study (experiment 9).** 15 public nginx and HAProxy configs chosen by rules written before the run. With
  the harness's TLS 1.3-only `browser-like` profile: 11 negotiate `X25519MLKEM768`, 2 are TLS 1.2 only, 0 completed on
  another group, 2 did not start (HAProxy 3.2.28 rejects `challenge-ready` and `reqadd`). Six started as obtained.
  **Not representative of the internet**; below the planned 20; the images' OpenSSL 3.5 defaults include the hybrid
  group. Chrome 159 and Firefox 162 ClientHellos were captured once each (headless) and compared with the synthetic
  profiles; replaying them is a separate verdict source. Link-only records hold a URL and a hash, not source text.
- **Two harness defects found by the corpus, fixed:** a TLS 1.2 handshake was reported as SSLv3 (the harness read a
  cipher's introduction version), and a binary HTTP/2 frame in client output aborted a run with a decode error.
- `tools/fresh_clone_check.sh`, and README sections on the limits of loopback and on related tools.
- **Origin-leg TLS** (`docs/origin-leg.md`). When an origin config is named, the harness records the
  origin-leg group from that origin's log. The client handshake and the origin hop are separate facts.
  Cloudflare Tunnel is not this measurement.

## Manifest schema

Every change since v0.2.0 is additive; bundles written by older versions still load.

| Version | Change |
|---|---|
| 1.3 | `results[].policy`, top-level `policies`, `policies.json` |
| 1.4 | optional `results[].config_findings`; `hello_retry_request` and `hrr_selected_group` on each handshake |
| 1.5 | `client_hello_bytes` on each handshake; the `TICKET_KEYS_NOT_PERSISTENT` finding, whose `cve` is null |
| 1.6 | optional `baseline.origin_leg` and origin-leg verdicts |

v0.2.0 wrote schema 1.2. See [result-schema.md](result-schema.md) and [schema-policy.md](schema-policy.md). A consumer
should treat an unknown enumeration value as "unknown", not as an error.

## Limits of loopback

Every handshake runs between two containers on one Docker host with no route out: no NAT, firewall, load balancer,
CDN or path MTU below the bridge. Consequences, from experiments 5 to 8:

- **No middlebox was tested, and the harness does not claim to catch one.** A 1,480-byte ClientHello split into 2 or
  3 segments completed 108 of 108 times on nginx 1.29.8 and HAProxy 3.2.28; the only failures came from a test proxy
  written for the experiment.
- **`pqgh run` does not restart or reload a gateway.** Experiments 6 and 8 did that by hand. A restart made both
  pinned images reject a saved session; the negotiated group was unaffected in every case.
- **Two browser captures** (Chrome 159, Firefox 162), headless, one machine. Safari and other versions were not captured.
- **Pinned images and client only.** Results are for the versions in `images.lock.json`.

## What is UNVERIFIED

28 claims in [claims.md](claims.md) are UNVERIFIED in the current register (2026-12-17 UTC); at preparation on
2026-12-10 the count was 26. The release-relevant ones:

- **The Security tab and alert closing** (C298): Code Scanning accepted the SARIF and the alerts API listed the results
  (C194, C203, C204 are now MEASURED, from the 2026-12-10 runs), but the page was not opened and no changed upload was made.
- **A second-machine fresh-clone run** (C292): one run passed from a local path on the author's machine.
- **Safari and other browser versions** (C234, C288), and **any claim beyond the 15 corpus configs** (C287).
- **The release workflow itself** (C137, C138): it has never run, so no signed artifact or provenance file exists.
- **Real middleboxes** (C214, C215, C252).

The full list, generated from the register:

| Claim | What is not verified | Why |
|---|---|---|
| C062 | Whether HAProxy 2.8 documents `ssl-default-server-curves` (the manual was only partly read). | The docs already say so; the build tested rejects it, the manual was not read in full. |
| C109 | The draft is an individual Internet-Draft. | Stated by the maintainer; the draft's own header says "Network Working Group" and its name is `draft-becker-...` (not `draft-ietf-...`), which suggests but does not prove it. |
| C110 | The NSA CNSA 2.0 FAQ says the two quoted sentences, and names IKEv2 as the exception. | Quoted as supplied by the maintainer. The NSA host answered "Access Denied" to an automated download on 2026-12-10, so the FAQ was not read here. Source: `https://media.defense.gov/2022/Sep/07/2003071836/-1/-1/1/CSI_CNSA_2.0_FAQ_.PDF` |
| C111 | The December advisory's RFC 10024 hybrid wording. | Not read; the docs make no claim about it. |
| C120 | GitHub private vulnerability reporting is available on the repository. | Measured as **disabled** on 2026-12-10 (`gh api repos/ss1738/pq-gateway-harness/private-vulnerability-reporting` returned `{"enabled":false}`). The maintainer has to enable it; SECURITY.md states a fallback. |
| C137 | The release workflow signs, attests and creates a draft release on a real tag push. | Never run on GitHub. Keyless signing needs a real OIDC token; the SLSA generator and `gh release create` ran nowhere. |
| C138 | The `cosign verify-blob` and `slsa-verifier verify-artifact` commands in docs/releasing.md verify a real release. | Flags exist (C135, and the v2.7.1 README for slsa-verifier); no real signed release exists to run them on. |
| C144 | The deprecation window (two minor releases and six months) and the acknowledgement and update times in SECURITY.md are the maintainer's commitments. | They are promises, not facts about the code. Nothing can measure them yet. |
| C148 | The Docker version and architecture on GitHub Actions runners. | Never recorded; CI results are known only to pass. |
| C152 | The score of the repository on GitHub after these commits are pushed. | Not measured: commits have been pushed, but the repository score has not been checked. Pinned actions, Dependabot, CodeQL and SECURITY.md should raise four checks, but that is a prediction. |
| C165 | The symptom also occurs in nginx or HAProxy built on an unpatched OpenSSL 3.5.5. | Not tested; measured on `openssl s_server` only. |
| C172 | The OBSERVED state is reachable on a pinned gateway image. | No pinned image reproduces it; tested only on the saved upstream s_server trace. |
| C214 | Real middleboxes, firewalls or load balancers fail or succeed on a split ClientHello. | Not tested: loopback only, no real device in the path. Cloudflare reports ~0.34% of scanned origins failing; that figure was not reproduced. |
| C215 | The harness detects a ClientHello-splitting middlebox failure. | The harness was not run through any of these paths; the experiment used the raw client. |
| C223 | Connections already open at the reload, and sessions resumed after it, keep or change their group. | Not tested; only new connections were measured. |
| C234 | `browser-like` resembles Safari, other versions of Chrome or Firefox, headed browsers, or the TLS fingerprint of any browser. | Chrome 159 and Firefox 162 were captured once each (experiment 9, headless); `browser-like` differs from both in size, suites and extensions. Safari was not captured. |
| C246 | The same applies to a restart onto a new host or a fleet behind a load balancer. | Not tested. |
| C252 | The harness catches middlebox failures with a split or oversized ClientHello. | Experiment 5 never ran the harness through a middlebox path; the README says it does not claim this. |
| C263 | The gate result generalises beyond the two synthetic demo configs and one mutation. | Not tested; see the limits section of the write-up. |
| C287 | The corpus result generalises to configs outside this sample, or to the wider internet. | Not tested; the sample is 15 configs chosen by fixed rules. |
| C288 | Safari, other Chrome or Firefox versions, or headed browsers send the same group list and key shares as the captured Chrome 159 and Firefox 162. | Not captured. |
| C292 | The fresh-clone check passes on a second machine, from the public GitHub URL, or on Linux. | Not run. The run above used a local path on the author's machine; the images and the pip cache were already present. |
| C295 | None of these tools lacks a feature that is described only in files not read (source code, other docs pages, translated editions), and the Radar post-quantum page behaves as the Cloudflare blog describes. | Not read: PQ-TLS source and most docs; QuantumHello and QuantaSeek source; radar.cloudflare.com/post-quantum (HTTP 403). |
| C297 | Nobody uses the old repository's Action or `ghcr.io` image, the image is published, and an archived repository still works as an Action. | Usage is not visible through the public API; the image and the Action were not run; archiving was not tested. |
| C298 | The alerts render on the repository's Security tab as the alerts API describes, and an alert closes when a later upload no longer contains its result. | Only the REST API and job logs were read; the web page was not opened and no second, different upload was made. |
| C304 | On GitHub, two different policies failing on one config stay two separate alerts. | Every upload so far had one policy (`cnsa-kex`) per config. C302 only shows that GitHub's own line hash would not separate them, using a port of its algorithm. |
| C310 | The origin-leg result generalises to CDNs, Cloudflare Tunnel, browsers, or a production path. | Not tested. The measurement is two local containers, generated OpenSSL clients, and the origin's own log. |
| C311 | The edge-to-origin ClientHello is captured and compared with the origin log. | Not implemented. The saved direct origin probe is labelled as not that ClientHello. |

## Checks at preparation (MEASURED, 2026-12-10, macOS arm64, Docker 28.3.3, Python 3.15.0)

Run on the tree that carries version `0.3.0`, at the commit before the one that refreshed this section:

- `make test`: 478 passed.
- `make lint`: ruff check passed, ruff format reported 100 files already formatted, mypy found no issues in 61 source files.
- `make claims`: 175 claims (137 measured, 13 inferred, 25 unverified), all 5 checks PASS.
- `make demo`: all 23 checks passed.
- `shellcheck tools/fresh_clone_check.sh`: no findings.

These ran on one machine.

## Checks after origin-leg TLS (MEASURED, 2026-12-16 UTC, macOS arm64, local Docker, this working tree)

These ran on the untagged `0.3.0` tree after origin-leg TLS, the `report` schema check, and the origin-log delta fix were added. Nothing was tagged or released.

- `make test`: 517 passed.
- `make lint`: ruff check passed, ruff format reported 104 files already formatted, mypy found no issues in 62 source files.
- `make claims`: 189 claims (148 measured, 13 inferred, 28 unverified), all 5 checks PASS. This local run was before
  C314 was added; the current register has 190 claims (149 measured, 13 inferred, 28 unverified).
- `make demo`: all 23 checks passed.
- Origin-leg integration tests: `tests/integration/test_origin_leg.py` passed against `nginx:1.29` and `haproxy:3.2`, including the non-proxying-edge regression.

## Checks on GitHub after origin-leg TLS (MEASURED, 2026-12-16 UTC)

These are GitHub Actions results, not a `v0.3.0` release (C314).

- **First CI run**, on `695e55c` ([run 49889177674](https://github.com/ss1738/pq-gateway-harness/actions/runs/49889177674)):
  failure. `lint-and-unit` failed and `integration` was skipped.
- The cause was claims dated 2026-12-17 while the runner was still on 2026-12-16 UTC; `e8d8901` changed the dates.
- **CI** on `e8d8901` ([run 49891173912](https://github.com/ss1738/pq-gateway-harness/actions/runs/49891173912)): success,
  `lint-and-unit` and `integration` both passed.
- **CodeQL** on `e8d8901` ([run 49891173876](https://github.com/ss1738/pq-gateway-harness/actions/runs/49891173876)): success.
- **Action test** on `e8d8901` ([run 49891173835](https://github.com/ss1738/pq-gateway-harness/actions/runs/49891173835)):
  success.

## Earlier checks on GitHub (MEASURED, 2026-12-10, after the push of `e98c634`)

- **CI** ([run 48548705520](https://github.com/ss1738/pq-gateway-harness/actions/runs/48548705520)): success,
  `lint-and-unit` and `integration` both passed.
- **Action test**, on push ([48548705693](https://github.com/ss1738/pq-gateway-harness/actions/runs/48548705693)) and by manual
  dispatch ([48549454655](https://github.com/ss1738/pq-gateway-harness/actions/runs/48549454655)): both succeeded. Both
  uploads were accepted and processed, and the alerts API listed two open `PQGH001` alerts at line 1 of the two config
  files. GitHub warned on both uploads that its line fingerprints differ from ours (C299). Details:
  [evidence/action-run/summary.md](evidence/action-run/summary.md).
- **CodeQL** reported 2 alerts in `tools/corpus_fetch.py` (`py/incomplete-url-substring-sanitization`, lines 26 and 31) on
  `e98c634`. Both were fixed by `170ef91` and the alerts API lists them as `fixed` (C301).

## How to verify this release

Nothing below has been run against a published v0.3.0, because none exists.

1. **From source, on any machine with Docker and Python 3.11+** (MEASURED once, on the author's machine, from a local path):
   `tools/fresh_clone_check.sh <repository path or URL>`. It clones into a temporary directory, runs `make setup`,
   `make demo` (23 checks) and `pqgh gate`, and prints timings and versions. It uses no file from your working tree.
2. **The checks CI runs:** `make test lint demo claims`. `make claims` fails when the docs drift from the repository.
3. **A bundle:** `pq-gateway-harness verify <bundle>` re-reads a saved bundle and checks schemas, hashes and files.
4. **Signed artifacts, after the maintainer tags and the Release workflow runs** (UNVERIFIED: the workflow has never
   run): the `cosign verify-blob` and `slsa-verifier verify-artifact` commands in [releasing.md](releasing.md). The
   SLSA generator and verifier are archived upstream; that page says so and records the decision it leaves open.
   `v0.2.0` has no signatures and its tag must not move.

## Known gaps worth knowing before use

- GitHub private vulnerability reporting was measured as disabled on 2026-12-10 (C120); [SECURITY.md](../SECURITY.md)
  says how to report instead.
- The Action pins the actions it uses by hash. The Action test has run on GitHub; the Security tab page was not opened
  and alert closing was not checked (C298, UNVERIFIED).
