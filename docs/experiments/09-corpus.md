# Experiment 9: a corpus of real nginx and HAProxy configs

**Status: run on 2026-12-10.** The method (commit `7600320`) and deviations 1 to 9 (`e1b320e`) were committed before any config was
run. Deviations 10 to 12 were written before attempt A but were committed together with the results, so git does not
prove their timing; the method text was not changed afterwards.

## Question

Of a fixed, small set of publicly available nginx and HAProxy TLS configs, how many keep `X25519MLKEM768`
when run unchanged (apart from what is needed to start) against the pinned gateway images, how many silently
drop it, and how many fail to start? **The sample is small and chosen by the rules below. It is not
representative of the internet, and nothing here is a statement about how the wider internet is configured.**

## Selection method (fixed before fetching anything)

Date of selection: **2026-12-10**. What I knew before writing this: that the sources below exist and that the
machine has network access, Docker, the pinned images and Chrome but no Firefox. I had not opened any file from them.

### Sources, in this order

| Id | Source | What is taken |
|---|---|---|
| S1 | Mozilla SSL Configuration Generator, `github.com/mozilla/ssl-config-generator` | Its output for nginx and HAProxy for each of the profiles **modern, intermediate, old**: 6 configs. Options at the generator's defaults. If the generator accepts a server version and OpenSSL version, use the pinned ones (nginx 1.29.8 with OpenSSL 3.5.5; HAProxy 3.2.28 with OpenSSL 3.5.9); if not, its defaults. |
| S2 | Certbot, `github.com/certbot/certbot`, the directory holding `options-ssl-nginx*.conf` (the TLS option fragments Certbot installs) | Every `options-ssl-nginx*.conf` file in that directory at the default branch head. Each is an include fragment, so it is placed in a minimal `server` block with one `include` line (the wrapper is recorded as an edit). |
| S3 | The nginx documentation page "Configuring HTTPS servers" (`nginx.org`) and its source in `github.com/nginx/nginx.org` | The first complete `server` example on the page that contains an `ssl_certificate` directive. |
| S4 | HAProxy upstream, `github.com/haproxy/haproxy`, directory `examples/`, every `*.cfg` file at the default branch head | **Screening rule:** a file is run only if it contains a `bind` line with the `ssl` keyword. A file without one is recorded as "excluded: no TLS termination" and not run. |
| S5 | Widely copied tutorial snippets, found by these four web searches, run once on 2026-12-10, standard mode: (Q1) `nginx ssl configuration example tls 1.3`; (Q2) `nginx https server block ssl_protocols ssl_ciphers tutorial`; (Q3) `haproxy ssl termination configuration example bind ssl crt`; (Q4) `haproxy tls 1.3 configuration ssl-default-bind-ciphersuites example` | The first 3 results of each query, in the order the search returned them, skipping a URL already taken. From each page, the first complete configuration (a whole `server` block, or a `frontend` with its `bind`) that contains a TLS directive. A page with none is recorded as "excluded: no complete TLS config on the page". Up to 12 configs. |

### Inclusion and exclusion rules

1. Include everything the table above selects. **No config is added, replaced or dropped after any config has been
   run.** If a source yields fewer than expected, the shortfall is the result; nothing is substituted.
2. A config that fails to start is **kept** and reported as "fails to start" with the error, not removed.
3. A config that is only a fragment is wrapped, not rewritten (S2).
4. Duplicate content (same SHA-256 after normalising line endings) is counted once and the duplicate recorded.
5. The target is at least 20 configs. If fewer survive the rules, the report says how many and does not pad.

### Licence handling

Each config's record holds: source URL, access date, commit or page version, licence, and SHA-256.

- **Redistributable** (an OSI licence read from the source's own LICENSE file or page, for example Apache-2.0,
  MPL-2.0, BSD-2-Clause, GPL-2.0): the file is stored under `corpus/files/` with the licence noted.
  GPL and LGPL files are stored with their licence and attribution intact.
- **Forbids redistribution, or unclear** (every tutorial page unless it states an open licence that I read on the
  page itself): **only the URL, the extraction rule and the SHA-256 are committed**, under `corpus/linked/`.
  The text is fetched at run time and checked against the hash; a mismatch is reported, not hidden.

### How each config is run

- Images: the digest-pinned nginx and HAProxy images in `images.lock.json`; client image `pqgh-client:0.1`.
  An nginx config runs only on nginx and an HAProxy config only on HAProxy.
- Client profiles: the five defaults plus `hybrid-deferred`; policy `web-default` evaluated; no mutations.
- **Edits.** Each config is first run exactly as obtained (wrapped for S2). If it does not start, the
  failure text is recorded. It is then run once more with only these edit kinds: certificate and key paths and
  names, `server_name`, listen ports and addresses, `include` paths, and removing a `daemon`/`user`/`pid`-style
  line the container cannot honour. **No TLS directive (protocols, groups, curves, ciphers) is edited.** Each edit
  set is saved as a unified diff next to the result. If the edited run still does not start, it is recorded as
  "fails to start".
- Reported per config: start (yes/no and why), negotiated group per profile, whether a HelloRetryRequest occurred,
  errors, and the `web-default` gate exit code and line.
- A config counts as **keeping** X25519MLKEM768 if the `browser-like` handshake negotiated it; as **dropping** it
  if `browser-like` completed on another group; as **failing to start** if the gateway did not start after the
  allowed edits. Anything else is reported separately and not forced into these bins.
- **Anything surprising** is re-run three times and the raw handshake shown. No finding goes into the README
  until it was repeated and is in the claims register.

### Browser captures (separate section of this experiment)

Chrome and Firefox ClientHellos are captured in a controlled run against a loopback throwaway server, with
the group list, key shares, extension order and size extracted from the bytes. **Firefox is not installed on this
machine** (only `Google Chrome.app` was found in `/Applications`). Unless it is made available, the Firefox
capture is reported as **not done**; it is not inferred from Chrome. A replayed capture is a separate verdict
source and is labelled as such.

## Deviations

Everything below was decided **before any config was run**; the counts are the result of applying the rules above,
not of looking at handshake outcomes. Date: 2026-12-10.

1. **S1: the named repository is archived.** `mozilla/ssl-config-generator` now only redirects to
   `github.com/tlsref/configurator`, the community successor (MPL-2.0, commit `6bcb59583f74`). The same tool is used
   from there. It was run under node with a stand-in for the HTML form instead of in a browser, because the Chrome
   extension was not connected in this session; the recipe, shims and guideline hash are in `tools/corpus_s1/`.
2. **S1: only 4 of the expected 6 configs exist.** The generator's current guideline (v6.0) offers `modern` and
   `intermediate` only. There is no `old` profile, and I did not substitute an older guideline. Shortfall: 2.
3. **S1 licence.** The generator is MPL-2.0; no licence is stated for what it outputs. Unclear, so these 4 are stored
   as link-only records (URL fragment, recipe, SHA-256 of the output without its dated first line).
4. **S2: the directory moved.** The files are now in `certbot/src/certbot/_internal/plugins/nginx/tls_configs/`
   (4 files: `options-ssl-nginx.conf`, `-old`, `-tls12-only`, `-tls13-session-tix-on`).
5. **S3: the first example is not literally complete.** It contains a `...` placeholder line. It is taken as is; the
   placeholder is an allowed edit (it is not a TLS directive) and is saved as a diff.
6. **S4: 3 of 12 files terminate TLS** (`acme-lua.cfg`, `basic-config-edge.cfg`, `keylog-test.cfg`). The other 9 are
   recorded as "excluded: no TLS termination" by the screening rule.
7. **S5: my extractor was too narrow on its first pass.** Version 1 read `<pre>` blocks only and found 1 config
   (`pages-extractor-v1.json` is kept). Version 2 also reads multi-line `<code>` blocks and takes a gist from its
   `/raw` text. The rule did not change; the implementation did. S5 yields **3 configs** from the 12 pages: 7 pages were
   excluded as duplicates by content or URL, and 5 for having no complete TLS config as served to a plain HTTP client
   (this includes a page that renders its text with JavaScript).
8. **Sample size.** The sources yield **15 configs**: 4 (S1) + 4 (S2) + 1 (S3) + 3 (S4) + 3 (S5). That is below the
   target of 20 (rule 5). I am not adding sources to reach 20, because that would be choosing after seeing the count.
9. **Harness features used, not edits.** The manifest options `provision_certs` (mount the throwaway certificate at
   whatever path the config names), `mounts` and `tmpfs` are used to supply files. They are recorded in
   `corpus/manifest.yaml` and are not changes to config text.
10. **Allowed edit kinds, completed before the first run.** The method listed paths, names, ports, includes and
    removing container-incompatible lines. Three more are needed for text that is not a whole config file, and are
    allowed for the same reason: wrapping a bare `server` block in `events {}` and `http {}`; restoring a closing
    brace that extraction cut off; removing a `...` placeholder line. Still never a TLS directive.
11. **Link-only records and diffs.** A diff of a link-only config would reproduce its text, so for those records the
    committed evidence is the list of edit operations (short replace pairs in `tools/corpus_edits.py`), the SHA-256
    of the edited text and of the diff, and the diff is regenerated into the git-ignored cache.
12. **How attempt A is defined.** Attempt A runs each config exactly as obtained, except S2 fragments, which get
    the minimal wrapper the method describes (a server block with `listen`, certificate lines and one `include`
    of the fragment, mounted by the harness). `provision_certs` is on in every attempt so that certificate paths
    named in a config resolve to the throwaway certificate.

## After the first run (disclosed, not hidden)

13. **My first execution of the whole procedure was invalid and was redone.** The runner wrote every S2
    fragment to one file, so all four Certbot configs ran the last fragment written (`default`). I noticed because
    `s2-certbot-tls12-only` reported TLS 1.3 and `X25519MLKEM768`, which a `ssl_protocols TLSv1.2` config cannot do.
    The runner now writes one fragment file per config and prints the negotiated TLS version. Every attempt (A, B1,
    B2, F1 to F3) was then run again from scratch. The first results are not in the evidence.
14. **Two harness defects were found by the corpus and fixed in their own commits** (below). The final runs use the
    fixed harness (`437e54d`, `fb87c2c`).
15. **Attempt rounds.** Edits were applied in rounds (B1, B2) and a config only got the edits it needed; the
    operations are in `tools/corpus_edits.py`. Attempt A showed that the S1 nginx output also lacks `events {}`, not
    only bare server blocks; adding it was treated as the same "structure" kind as deviation 10.
16. **Link-only records and what the evidence contains.** Harness manifests quote gateway log lines and file names
    (for example the gist's `/certs/star_example_com.pem`). No config text of a link-only record was committed; I did
    not edit manifests to remove those quoted names.
17. **Local paths redacted after the first commit of the evidence (2026-12-10).** A scan of the committed evidence found
    the author's home directory, per-user macOS temp directories and the scratch directory in 16 files (521
    occurrences: manifests, run output, the step 4 gate evidence, experiment 3 results, one scorecard). They were
    replaced textually with `<HOME>`, `<TMPDIR>` and `<SCRATCH>`; nothing else in those files was changed, and no
    measured value contains such a path. The hostname and IP addresses other than documentation, loopback and
    Docker-bridge ones (172.17.0.1) did not appear. Evidence files were therefore edited after they were produced;
    the local commits that held the text were then rewritten (deviation 19). One line outside this experiment, the
    home directory in `examples/demo-output.txt`, is still present in the two oldest commits that are already
    published; the tip of the published branch no longer has it.
18. **Link-only records: what is and is not in the repository.** `corpus/` holds no file for the six link-only records, only
    URL, version, licence note and SHA-256 in `INDEX.json`. Searches over every tracked and untracked file found no
    block of two consecutive lines of any of them. Short single-line fragments do exist: the one-line anchors in
    `tools/corpus_edits.py` and `edits.json` that say what was replaced (for example `errorfile 400 ...`, `http {`,
    `www.example.com.crt`), and gateway error output that quotes a directive or a file name (`reqadd`,
    `/certs/star_example_com.pem`). They are standard directives and names, kept because the edit diff must be
    reproducible; they are not a copy of the sources.

19. **Local history was rewritten once (2026-12-10) to remove the paths in deviation 17.** Commit hashes of local
    commits quoted in this file and in run manifests were updated to the rewritten commits; the content of every
    rewritten commit is identical except for the redacted strings. Published history is untouched.

## Results (sample of 15 configs; not representative of the internet)

MEASURED on one host (arm64 Docker Desktop), pinned images (nginx 1.29.8 / OpenSSL 3.5.5, HAProxy 3.2.28 /
OpenSSL 3.5.9), client `pqgh-client:0.1`. Driver: `tools/run_corpus.py`; table from `tools/corpus_report.py`;
raw: [`evidence/exp9/`](evidence/exp9/) (`attempt-A` as obtained, `attempt-B1`/`B2` edit rounds, `attempt-F1` to
`F3` three repeats of every config in its final form; F2 and F3 keep `results.json`, the gate output and the run
output, and their identical manifests and config copies were dropped for size, so only F1 has them).

Three repeats of the final pass identical in every profile, group, HRR and gate line: **True**

| Config | Gateway | Starts as obtained | Edits needed | Starts finally | browser-like | HRR (hybrid-deferred) | pq-only | classical-only | tls12-only | web-default gate |
|---|---|---|---|---|---|---|---|---|---|---|
| `s1-nginx-modern` | nginx | no | 1 (structure) | yes | TLSv1.3 X25519MLKEM768 | False (X25519) | TLSv1.3 X25519MLKEM768 | TLSv1.3 X25519 | fails (tlsv1 alert protocol version) | PASS |
| `s1-nginx-intermediate` | nginx | no | 1 (structure) | yes | TLSv1.3 X25519MLKEM768 | False (X25519) | TLSv1.3 X25519MLKEM768 | TLSv1.3 X25519 | TLSv1.2 X25519 | PASS |
| `s1-haproxy-modern` | haproxy | yes | - | yes | TLSv1.3 X25519MLKEM768 | False (X25519) | TLSv1.3 X25519MLKEM768 | TLSv1.3 X25519 | fails (tlsv1 alert protocol version) | PASS |
| `s1-haproxy-intermediate` | haproxy | yes | - | yes | TLSv1.3 X25519MLKEM768 | False (X25519) | TLSv1.3 X25519MLKEM768 | TLSv1.3 X25519 | TLSv1.2 X25519 | PASS |
| `s2-certbot-old` | nginx | yes | - | yes | fails (tlsv1 alert protocol version) | False | fails (tlsv1 alert protocol version) | fails (tlsv1 alert protocol version) | TLSv1.2 X25519 | FAIL |
| `s2-certbot-tls12-only` | nginx | yes | - | yes | fails (tlsv1 alert protocol version) | False | fails (tlsv1 alert protocol version) | fails (tlsv1 alert protocol version) | TLSv1.2 X25519 | FAIL |
| `s2-certbot-tls13-session-tix-on` | nginx | yes | - | yes | TLSv1.3 X25519MLKEM768 | True (X25519MLKEM768) | TLSv1.3 X25519MLKEM768 | TLSv1.3 X25519 | TLSv1.2 X25519 | PASS |
| `s2-certbot-default` | nginx | yes | - | yes | TLSv1.3 X25519MLKEM768 | True (X25519MLKEM768) | TLSv1.3 X25519MLKEM768 | TLSv1.3 X25519 | TLSv1.2 X25519 | PASS |
| `s3-nginx-docs-https` | nginx | no | 5 (path, structure) | yes | TLSv1.3 X25519MLKEM768 | True (X25519MLKEM768) | TLSv1.3 X25519MLKEM768 | TLSv1.3 X25519 | TLSv1.2 X25519 | PASS |
| `s4-haproxy-acme-lua` | haproxy | no | - | no | fails to start | - | - | - | - | not evaluated |
| `s4-haproxy-basic-config-edge` | haproxy | no | 6 (env, path) | yes | TLSv1.3 X25519MLKEM768 | True (X25519MLKEM768) | TLSv1.3 X25519MLKEM768 | TLSv1.3 X25519 | TLSv1.2 X25519 | PASS |
| `s4-haproxy-keylog-test` | haproxy | no | 3 (name, path) | yes | TLSv1.3 X25519MLKEM768 | True (X25519MLKEM768) | TLSv1.3 X25519MLKEM768 | TLSv1.3 X25519 | TLSv1.2 X25519 | PASS |
| `s5-q1-1-nginx-ssl-module` | nginx | no | 4 (structure) | yes | TLSv1.3 X25519MLKEM768 | True (X25519MLKEM768) | TLSv1.3 X25519MLKEM768 | TLSv1.3 X25519 | TLSv1.2 None | PASS |
| `s5-q2-1-nginx-com-ssl-termination` | nginx | no | 4 (path, structure) | yes | TLSv1.3 X25519MLKEM768 | True (X25519MLKEM768) | TLSv1.3 X25519MLKEM768 | TLSv1.3 X25519 | TLSv1.2 X25519 | PASS |
| `s5-q3-3-gist-haproxy-ssl-termination` | haproxy | no | 12 (env) | no | fails to start | - | - | - | - | not evaluated |

Tally (browser-like, final form, n = 15): keeps X25519MLKEM768 **11**; TLS 1.2 only, so no hybrid is possible **2**; completes on another group (silently drops) **0**; fails to start **2**; other 0.

**How to read the columns.** "browser-like" is the harness's TLS 1.3-only profile offering `X25519MLKEM768` first.
"HRR" is what the `hybrid-deferred` profile saw (it offers the hybrid group but sends only an X25519 key share).
The gate column is `pqgh gate --policy web-default` (see [policies.md](../policies.md)); it describes the observed
handshake of `browser-like` and is not a statement about any standard.

### Counts

| Outcome (browser-like, final form) | Configs |
|---|---|
| Keeps `X25519MLKEM768` | 11 |
| TLS 1.2 only, so no hybrid is possible (the TLS 1.3-only client gets alert 70) | 2 (`s2-certbot-old`, `s2-certbot-tls12-only`) |
| Completes on another group (silently drops the hybrid group) | **0** |
| Fails to start | 2 (`s4-haproxy-acme-lua`, `s5-q3-3-gist-haproxy-ssl-termination`) |
| Sample size | **15** (4 + 4 + 1 + 3 + 3 by source; the target was 20) |

- **Started as obtained:** 6 of 15 (`s1-haproxy-*`, and all four `s2-*` with the wrapper). 7 more started after
  allowed edits; 2 never started. Edit counts and kinds are in the table. Diffs of stored configs are in
  `evidence/exp9/attempt-B1/*.diff` and `attempt-B2/*.diff`; for link-only configs only the operation list
  (`edits.json`) and hashes are committed (deviation 11).
- **Why the two did not start** (after every allowed edit): `s4-haproxy-acme-lua` uses the `acme` section keyword
  `challenge-ready`, which HAProxy 3.2.28 does not know, and needs a Lua file that is not in the container (the
  example comes from the development branch; no allowed edit fixes a keyword). `s5-q3-3` uses `reqadd`, removed in
  HAProxy 2.1 ("The 'reqadd' directive is not supported anymore since HAProxy 2.1"): a widely copied snippet that no
  longer starts on a current HAProxy.
- **Why zero configs drop the hybrid group, and what that does not mean.** The pinned images use OpenSSL 3.5, whose
  default groups include `X25519MLKEM768`. Only the four S1 configs set a group list, and they list the hybrid group
  first. None of the 15 sets a classical-only list. So the 0 is a property of this sample and these images, not
  evidence about configs in the wild. Where `hybrid-removal` is applied to a config that starts, the harness already
  measures that the group is lost (experiment 1 and the demo).
- **Gate:** `web-default` PASS 11, FAIL 2 (the two TLS 1.2-only configs: the handshake failed with alert 70), not
  evaluated 2 (did not start).

### Things I did not expect, each repeated three times

1. **The harness crashed on one config** (`UnicodeDecodeError` on the `tls12-only` profile): nginx with `http2 on`
   sends a binary HTTP/2 SETTINGS frame that `s_client` prints raw. 3 of 3; the other profiles 3 of 3 fine. Fixed in
   `437e54d`. Raw bytes: `evidence/exp9/surprise-utf8/` (claims C270, C271).
2. **The harness reported SSLv3 for a TLS 1.2 handshake** (`New, SSLv3, Cipher is AES256-SHA` next to
   `Protocol : TLSv1.2`). 3 of 3. Fixed in `fb87c2c`. Raw: `evidence/exp9/surprise-sslv3/` (C272, C273).
3. **An explicit group list changes what a client that defers its hybrid share gets.** On the S1 configs (explicit
   `X25519MLKEM768:X25519:...`) the `hybrid-deferred` client got `X25519` in the first ServerHello with no
   HelloRetryRequest. On the default-group configs the server sent a HelloRetryRequest and the handshake finished on
   `X25519MLKEM768`. 3 of 3 for `s1-nginx-modern` and `s2-certbot-default`
   (`evidence/exp9/surprise-deferred-hybrid/three-repeats.txt`). Experiments 1 and 2 measured this on synthetic
   configs; here it is on public ones. Browsers send a hybrid share first (below), so it matters only for clients
   that do not (claim C281).

## Browser ClientHellos

**Chrome and Firefox are both captured, separately.** Chrome is below. Firefox has its own section after the Chrome replay;
nothing about one browser is inferred from the other. Safari is installed but was not asked for and was not captured.

Method: the pinned nginx image on a bridge network with its TLS port published on `127.0.0.1:18443` only, a
`tcpdump` in its network namespace, and Google Chrome 159.0.8154.58 launched headless (`--headless=new --dump-dom`)
three times with a fresh profile directory each, against `https://localhost:18443/` (so the hello carries an SNI).
The self-signed certificate is accepted with `--ignore-certificate-errors`. The first launch opened two TLS
connections, so there are four ClientHellos. Raw captures and hello bytes: `evidence/exp9/browsers/chrome-*.pcap`,
`chrome-*-conn*.clienthello.bin`; decoded: `chrome-decoded.json`; driver: `tools/browser_capture.py`,
`tools/browser_compare.py`.

Browser: Google Chrome 159.0.8154.58, headless, three launches, 4 ClientHellos with SNI `localhost`. Profiles: the `browser-like` and `hybrid-eager` s_client captures from experiment 7 (OpenSSL 3.5.10).

| | Chrome (4 hellos) | `browser-like` | `hybrid-eager` |
|---|---|---|---|
| Hello bytes on the wire | 1981, 2013, 2013, 1917 | 1484 | 1480 |
| Cipher suites offered | [16] | 3 | 3 |
| supported_groups | ['GREASE(0x3a3a)', 'X25519MLKEM768', 'X25519', 'secp256r1', 'secp384r1'] | ['X25519MLKEM768', 'X25519', 'secp256r1', 'secp384r1'] | ['X25519MLKEM768', 'X25519'] |
| Key shares (bytes) | [('GREASE(0x3a3a)', 1), ('X25519MLKEM768', 1216), ('X25519', 32)] | [('X25519MLKEM768', 1216), ('X25519', 32)] | [('X25519MLKEM768', 1216), ('X25519', 32)] |
| supported_versions | ['GREASE(0x0a0a)', '0x0304', '0x0303'] | ['0x0304'] | ['0x0304'] |
| GREASE present | [True, True, True, True] | False | False |
| Extension count | [19] | 12 | 12 |
| Distinct extension orders across Chrome's 4 hellos | 4 of 4 (GREASE entries treated as equal) | 1 (fixed) | 1 (fixed) |

- In Chrome's hellos and not in `browser-like`: ['0xca34', 'GREASE', 'application_settings', 'encrypted_client_hello', 'renegotiation_info', 'signed_certificate_timestamp', 'status_request']
- In `browser-like` and not in any Chrome hello: ['0x0016']


**Differences (MEASURED):** Chrome offers TLS 1.3 and 1.2, 16 cipher suites, GREASE, and 7 extensions `browser-like`
does not send; its extension order differs in each of the four hellos, so no fixed order is "the browser's order";
its hello is 1,917 to 2,013 bytes, 433 to 529 bytes larger than `browser-like`. The parts that decide the key
exchange match: the same groups in the same order and the same real key shares (`X25519MLKEM768` 1,216 bytes and
`X25519` 32 bytes). `browser-like` is TLS 1.3 only, which is why it fails against the two TLS 1.2-only configs where a
real Chrome would connect (next section). One browser version, headless, on one machine; headed Chrome, other
versions, Firefox and Safari were not compared.

### Replay of the captured hello (a separate verdict source)

**This is not a client-profile result and is not part of the tables above.** The four recorded Chrome ClientHello
byte strings were sent unchanged to each config that started, in its final form (`tools/replay_hello.py`,
`tools/netlab/replay.py`), and the server's first message was decoded. The handshake is not completed (the browser's
key material is not available), so this shows only what the server chose.

| Config | Hellos replayed | Server's first message |
|---|---|---|
| `s1-nginx-modern` | 4 | X25519MLKEM768, HRR False |
| `s1-nginx-intermediate` | 4 | X25519MLKEM768, HRR False |
| `s1-haproxy-modern` | 4 | X25519MLKEM768, HRR False |
| `s1-haproxy-intermediate` | 4 | X25519MLKEM768, HRR False |
| `s2-certbot-old` | 4 | TLS 1.2 ServerHello without key_share (suite 0xc02f), HRR False |
| `s2-certbot-tls12-only` | 4 | TLS 1.2 ServerHello without key_share (suite 0xc02f), HRR False |
| `s2-certbot-tls13-session-tix-on` | 4 | X25519MLKEM768, HRR False |
| `s2-certbot-default` | 4 | X25519MLKEM768, HRR False |
| `s3-nginx-docs-https` | 4 | X25519MLKEM768, HRR False |
| `s4-haproxy-basic-config-edge` | 4 | X25519MLKEM768, HRR False |
| `s4-haproxy-keylog-test` | 4 | X25519MLKEM768, HRR False |
| `s5-q1-1-nginx-ssl-module` | 4 | X25519MLKEM768, HRR False |
| `s5-q2-1-nginx-com-ssl-termination` | 4 | X25519MLKEM768, HRR False |

Raw: `evidence/exp9/replay-results.json`. The two TLS 1.2-only configs answer a real Chrome hello with a TLS 1.2
ServerHello (no hybrid), where the TLS 1.3-only `browser-like` profile gets alert 70. The experiment shows that
the two differ; it does not say which one users see more often.

## Firefox ClientHellos (separate capture)

Firefox 162.0 was not installed, so it was downloaded on 2026-12-10 from Mozilla's official download
(`download.mozilla.org` redirects to `download-installer.cdn.mozilla.net/pub/firefox/releases/162.0/mac/en-US/`),
168,628,735 bytes. MEASURED: the DMG's SHA-256 equals the value in Mozilla's `SHA256SUMS`
(`5a4df3dc...dd536`); `gpg --verify SHA256SUMS.asc SHA256SUMS` reports a good signature from "Mozilla Software
Releases" (key `14F26682D0916CDD81E37B6D61B7B526D98F0353`, signing subkey `827E6586...6767AA3`, imported from
Mozilla's `KEY` file into a temporary keyring); the app is signed `Developer ID Application: Mozilla Corporation
(43AQ936H96)` and Gatekeeper reports "accepted, Notarized Developer ID". Caveat: the key's own identity was not
verified against an independent source, so the signature shows the file matches what that key signed, not who holds
the key. It is installed in `~/Applications/Firefox.app`. Record: `evidence/exp9/browsers-firefox/install-and-verification.txt`.

Capture: same pinned nginx and `tcpdump` setup as Chrome (`tools/browser_capture_firefox.py`), three headless launches
with a fresh profile each (telemetry, update and captive-portal checks off, see `profile-prefs.txt`), target
`https://localhost:18443/`. Starting the binary directly failed three ways with "Could not find profile folder" (cause
not investigated), so it is started with `open -n -W`; the launches ended by the script's 90 s timeout and the
processes were then killed, so the exit codes in `firefox-decoded.json` say `timeout`. Each launch sent 3 ClientHellos,
9 in total (why three per launch was not investigated).

Browser: Mozilla Firefox 162.0 (Mozilla's official download), headless, three launches, 9 ClientHellos with SNI `localhost`. Profiles: the `browser-like` and `hybrid-eager` s_client captures from experiment 7.

| | Firefox | `browser-like` | `hybrid-eager` |
|---|---|---|---|
| Hello bytes on the wire | [1887] (all 9 hellos) | 1484 | 1480 |
| Cipher suites offered | [15] | 3 | 3 |
| supported_groups | ['X25519MLKEM768', 'X25519', 'secp256r1', 'secp384r1', 'secp521r1'] | ['X25519MLKEM768', 'X25519', 'secp256r1', 'secp384r1'] | ['X25519MLKEM768', 'X25519'] |
| Key shares (bytes) | [('X25519MLKEM768', 1216), ('X25519', 32), ('secp256r1', 65)] | [('X25519MLKEM768', 1216), ('X25519', 32)] | [('X25519MLKEM768', 1216), ('X25519', 32)] |
| supported_versions | ['0x0304', '0x0303'] | ['0x0304'] | ['0x0304'] |
| GREASE present | [False] | False | False |
| Extension count | [17] | 12 | 12 |
| Distinct extension orders across Firefox's 9 hellos | 1 | 1 (fixed) | 1 (fixed) |

- In Firefox's hellos and not in `browser-like`: ['0x001c', '0x0022', 'encrypted_client_hello', 'renegotiation_info', 'signed_certificate_timestamp', 'status_request']
- In `browser-like` and not in any Firefox hello: ['0x0016']
- Firefox extension order: ['server_name', 'extended_master_secret', 'renegotiation_info', 'supported_groups', 'ec_point_formats', 'session_ticket', 'alpn', 'status_request', '0x0022', 'signed_certificate_timestamp', 'key_share', 'supported_versions', 'signature_algorithms', 'psk_key_exchange_modes', '0x001c', 'compress_certificate', 'encrypted_client_hello']


Raw: `evidence/exp9/browsers-firefox/` (pcaps, hello bytes, `firefox-decoded.json`).

**Replay (separate verdict source, not a profile result).** The 9 Firefox hellos were sent to the 13 configs that
started (117 replays, `evidence/exp9/replay-results-firefox.json`): 11 answer with X25519MLKEM768 and no HelloRetryRequest;
the two TLS 1.2-only configs answer with a TLS 1.2 ServerHello without key_share. Handshakes were not completed.

One Firefox version, headless, one machine, one run of three launches. Firefox was not tested on other versions,
platforms or in headed mode.

## Limits

- 15 configs chosen by fixed rules from the sources listed; **not representative of the internet or of any
  population of deployments**. Nothing here estimates how many real configs keep or drop a hybrid group.
- Two S1 profiles no longer exist, and every config the rules did not select is absent. Tutorials found by four
  searches on one day are an arbitrary slice.
- Pinned images only (OpenSSL 3.5.x defaults include the hybrid group); an older or distribution build would behave
  differently on the default-group configs. `provision_certs` and mounts stand in for real certificates and files.
- Edits were needed for 7 of the 13 configs that run; "keeps X25519MLKEM768" is for the final edited form.
- Chrome 159 and Firefox 162 only, both headless, one machine; Safari not captured; replays do not complete handshakes.
- Link-only records need the network to re-fetch (`tools/corpus_fetch.py`); S1 needs the generator recipe.
