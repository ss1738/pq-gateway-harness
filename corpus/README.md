# Corpus (experiment 9)

15 public nginx and HAProxy configs selected by the rules in
[`docs/experiments/09-corpus.md`](../docs/experiments/09-corpus.md) on 2026-12-10. Full records (source URL, access
date, commit or version, licence, SHA-256) are in [`INDEX.json`](INDEX.json).

- `files/` holds only configs whose licence I read and which allows redistribution. Each keeps its upstream licence:
  Apache-2.0 (Certbot), BSD-2-Clause (nginx.org), GPL-2.0 with the OpenSSL exemption (HAProxy examples). They are
  third-party files, not covered by this repository's licence.
- Records marked `linked` hold **no text**: a URL, how to obtain it and the SHA-256. `python3 tools/corpus_fetch.py`
  fetches them into `cache/` (git-ignored) and checks the hash.
- This is a small sample chosen by fixed rules. It is not representative of the internet.

| Id | Gateway | Source | Licence | Stored | SHA-256 (start) |
|---|---|---|---|---|---|
| `s1-nginx-modern` | nginx | S1 | generator MPL-2.0; licence of its output not stated | linked | `692e12f56520` |
| `s1-nginx-intermediate` | nginx | S1 | generator MPL-2.0; licence of its output not stated | linked | `04532493f8cd` |
| `s1-haproxy-modern` | haproxy | S1 | generator MPL-2.0; licence of its output not stated | linked | `44f1737a2719` |
| `s1-haproxy-intermediate` | haproxy | S1 | generator MPL-2.0; licence of its output not stated | linked | `4e2ae8aaf597` |
| `s2-certbot-old` | nginx | S2 | Apache-2.0 | stored | `fa4030b4a523` |
| `s2-certbot-tls12-only` | nginx | S2 | Apache-2.0 | stored | `b8518a1fa859` |
| `s2-certbot-tls13-session-tix-on` | nginx | S2 | Apache-2.0 | stored | `c4e1ab0a6e0a` |
| `s2-certbot-default` | nginx | S2 | Apache-2.0 | stored | `62567f8b39ad` |
| `s3-nginx-docs-https` | nginx | S3 | BSD-2-Clause (LICENSE of the nginx.org repository) | stored | `90cf75250293` |
| `s4-haproxy-acme-lua` | haproxy | S4 | GPL-2.0 with OpenSSL exemption (LICENSE of the haproxy repository) | stored | `6e3650a0775e` |
| `s4-haproxy-basic-config-edge` | haproxy | S4 | GPL-2.0 with OpenSSL exemption (LICENSE of the haproxy repository) | stored | `a9cdc57b2a87` |
| `s4-haproxy-keylog-test` | haproxy | S4 | GPL-2.0 with OpenSSL exemption (LICENSE of the haproxy repository) | stored | `b8b82e5aae36` |
| `s5-q1-1-nginx-ssl-module` | nginx | S5 | BSD-2-Clause (nginx.org documentation source) | stored | `c6d48ca6db15` |
| `s5-q2-1-nginx-com-ssl-termination` | nginx | S5 | not stated on the page; treated as unclear | linked | `58d964fcec3f` |
| `s5-q3-3-gist-haproxy-ssl-termination` | haproxy | S5 | no licence on the gist; unclear | linked | `03271438817c` |

Link-only records contain no source text in this repository, only the one-line edit anchors and error-message quotes described in
deviation 18 of `docs/experiments/09-corpus.md`.
