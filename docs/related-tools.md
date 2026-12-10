# Related tools: what was read, and what was not

This page backs the README section "How this differs from related tools". All reading happened on 2026-12-10.
Nothing here was run, and some pages were read in part only (stated per tool below). What each tool does is
**INFERRED** from its own documentation. The search counts are
**MEASURED** (a `grep -i -c` over the saved text of everything downloaded, which is more than I read). Quotes are under 25 words.

The tools answer different questions. Nothing here ranks them, and nothing says one is missing a feature that its
unread files might describe.

## PQ-TLS (PelagionRobotics/pelagion-quantum-handshake)

- Version 0.10.0 and MIT license, from the README and `LICENSE` on branch `main` (GitHub API: pushed 2026-12-10).
- **Read by me** (7 files from `raw.githubusercontent.com/PelagionRobotics/pelagion-quantum-handshake/main/`; lines
  longer than a few hundred characters were cut off in my view): `README.md`, `LIMITATIONS.md`, `ROADMAP.md`,
  `docs/README.md`, `docs/architecture.md`, `docs/philosophy.md`, `editions/en/toolkit/nginx/DRIFT.md`.
- **Downloaded and searched, not read:** `LICENSE` (the MIT identification comes from the README and the GitHub API),
  `docs/repository.md`, `editions/en/toolkit/README.md`, `editions/en/toolkit/nginx/README.md`,
  `editions/en/toolkit/visibility/README.md`, `editions/en/toolkit/collector/README.md`.
- **Not read:** the Python and Rust source, `docs/first-run.md`, `docs/capability-requirements.md`, the milestone
  and test-evidence files, `pytest-pqtls/` documentation, the PDFs and the 14 non-English editions. The repository
  has 1,005 tree entries; 13 were downloaded and 7 read.
- What the files say it does: a source scanner for Python, Java and Kotlin; an endpoint probe; a pytest fixture;
  an nginx drift check that fingerprints `nginx -T` output and tests the running listener; a Rust collector that
  counts requests by negotiated-group class; SARIF and CycloneDX export; a pull-request gate.
- Limits it states itself: collector counts are request-bearing log records at one terminator; CI does not run the
  nginx, Prometheus, Alertmanager or dashboard checks; automatic PR triggering and code-scanning upload are
  unverified. Its drift page says the check "sends no HTTP requests and never reloads NGINX".

## QuantumHello (singe/QuantumHello)

- **Read:** `README.md` (2,027 bytes) and the repository path list (50 paths). **Not read:** all Go source and tests.
- Checks, per the README: TLS 1.3 ML-KEM hybrids, a readiness grade, certificate public key and chain signature
  algorithms, by web page, API (`/api/check`) and `--check` on the command line.
- It states that it "does not claim to identify that scheme independently yet", about the TLS 1.3
  `CertificateVerify` signature scheme.
- **License: no license file found.** Searched: the GitHub API license field (null), `/LICENSE` and `/LICENSE.md`
  on `main` (both 404), and the 50-path tree listing.

## QuantaSeek (Mehrn0ush/QuantaSeek)

- Apache-2.0 from the header of `LICENSE` and the API. **Read:** `README.md` (15 KB; I read the start through the
  profile table and the Limitations section, not the part in between), the first 50 lines of `ROADMAP.md`, the first
  lines of `testbed/README.md`, and the 69-path list. **Not read:** the rest of those files, the Rust source, the
  rule catalogue, tests, schema.
- Checks, per the README: one rustls handshake (version, suite, group, signature scheme, chain); with `--probe`,
  per-group acceptance, preference, HelloRetryRequest, downgrade and ClientHello size and split tolerance; a rule
  catalogue and a NIST IR 8547 policy pack. The README is dated by the project to 2026-11-13 and says pre-1.0.
- Limits it states: probes offer TLS 1.3 only, QUIC is not implemented, ALPN is not offered, resumption and OCSP are
  not observed.

## Cloudflare: Automatic Key Exchange and the Radar check

- **Read in part** (text extracted from the HTML): the blog post https://blog.cloudflare.com/automatic-key-exchange-for-origins/
  (dated 2026-09-08 on the page; about the first third plus the Radar section),
  https://blog.cloudflare.com/post-quantum-visibility/ (the opening, about a fifth) and the developer docs page
  https://developers.cloudflare.com/ssl/origin-configuration/automatic-key-exchange/ (the opening and the scan section).
- **NOT OPENED:** https://radar.cloudflare.com/post-quantum itself. It answered HTTP 403 to a plain request. What
  this repository says about the Radar check comes from the Automatic Key Exchange blog post, which describes it.
- The blog says Cloudflare runs "a few lightweight TLS handshakes", each offering one group, per TLS 1.3 origin.
  The docs page says scans happen "approximately once per month"; I did not reconcile this with any other
  frequency mentioned in search summaries, which I did not use.
- It is a hosted service operated by Cloudflare, so no license applies in the sense of the table.
- A link between this work and that post: the blog explains why Cloudflare leads with a classical key share and
  relies on a HelloRetryRequest for the hybrid group, which matches the `hybrid-deferred` behaviour measured in
  experiments 1, 2 and 9. That is a resemblance, not a verification of Cloudflare's behaviour.

## Searches for absence claims

The counts cover everything downloaded, not only what I read. Raw output:
[`evidence/related-tools/search-counts.txt`](evidence/related-tools/search-counts.txt).

| Term | PQ-TLS (13 files) | QuantumHello (1) | QuantaSeek (3) | Cloudflare (3 page texts) |
|---|---|---|---|---|
| `haproxy` | 0 | 0 | 0 | 0 |
| `mutat` | 0 | 0 | 0 | 0 |
| `ssl_ecdh_curve` | 0 | 0 | 0 | 0 |
| `ssl-default-bind` | 0 | 0 | 0 | 0 |

Repository path lists: 1,005, 50 and 69 paths; none contains `haproxy` or `mutat`. A zero here means the term is
absent from the files read, not from the project.
