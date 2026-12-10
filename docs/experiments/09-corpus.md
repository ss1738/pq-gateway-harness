# Experiment 9: a corpus of real nginx and HAProxy configs

**Status: method written before any config was fetched or run (2026-12-10).** Results are added below in later
commits. The method section is not edited after results exist; changes are appended under "Deviations".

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
