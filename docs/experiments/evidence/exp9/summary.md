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
