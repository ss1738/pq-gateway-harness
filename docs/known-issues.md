# Known issues, measured

Everything below was **measured** with `pq-gateway-harness diagnose` (and the synthetic configs) on
2026-12-09, on an arm64 Docker host, against these official images pulled that day:

| Image | Gateway | TLS library | Digest |
|---|---|---|---|
| `nginx:1.25` | 1.25.5 | OpenSSL 3.0.11 | `sha256:a484819eb60211f52...ed7c72af059c` |
| `nginx:1.27` | 1.27.5 | OpenSSL 3.0.16 | `sha256:6784fb0834aa7dbbe...33d3c1c05f7d` |
| `nginx:1.29` | 1.29.8 | OpenSSL 3.5.5 | `sha256:1881968aff6f7cdcc...9e93a3ff87ea` |
| `haproxy:2.8` | 2.8.33 | OpenSSL 3.5.9 | `sha256:542e754c8aa9166...b24ad4e7674d` |
| `haproxy:3.0` | 3.0.32 | OpenSSL 3.5.9 | `sha256:ed8cd8bb21e0ee0...486e25a65c1c` |
| `haproxy:3.2` | 3.2.28 | OpenSSL 3.5.9 | `sha256:1333a4043a1ede2...d089ab0dc30f` |

Tags move. Re-run `diagnose` on your own images; do not rely on this page for newer ones.

## 1. HAProxy `errorfile` paths

| Path | 2.8.33 | 3.0.32 | 3.2.28 |
|---|---|---|---|
| `/usr/local/etc/haproxy/errors/400.http` | present | present | present |
| `/etc/haproxy/errors/400.http` | **absent** | **absent** | **absent** |

So a config with `errorfile 400 /usr/local/etc/haproxy/errors/400.http` starts on the official
images, and one that uses the Debian package path `/etc/haproxy/errors/400.http` fails with
`missing_errorfile` (the root cause is the absent file, not the config's syntax).
Tests: `haproxy-errorfile-standard` (starts), `haproxy-errorfile-debian-path` (fails, categorised).
Workaround: mount the files with `mounts:` in the manifest.

## 2. `/run/haproxy` for UNIX sockets

`/run/haproxy` and `/var/run/haproxy` are **absent** in all three official HAProxy images (the
Debian package creates `/run/haproxy`; the official image does not). A config with
`stats socket /run/haproxy/admin.sock` passes `haproxy -c` and then fails at start:

```text
[ALERT] (1) : Binding [/usr/local/etc/haproxy/haproxy.cfg:3] for frontend GLOBAL: protocol unix_stream:
cannot bind UNIX socket (No such file or directory) [/run/haproxy/admin.sock].
```

The harness reports `CONFIG_START_FAILED` with category `unix_socket_runtime_dir`. Workaround, which is
safe because it is a throwaway in-memory directory in a container with no network: set
`tmpfs: [/run/haproxy]` in the manifest. Tests: `haproxy-unix-socket` and `haproxy-unix-socket-tmpfs`.

## 3. HAProxy `ssl-default-server-curves`

| Keyword | 2.8.33 | 3.0.32 | 3.2.28 |
|---|---|---|---|
| `ssl-default-bind-curves` | accepted | accepted | accepted |
| `ssl-default-server-curves` | **rejected** | accepted | accepted |

Exact error from `haproxy -c` on `haproxy:2.8` (2.8.33):

```text
[ALERT] (1) : config : parsing [/t.cfg:2] : unknown keyword 'ssl-default-server-curves' in 'global' section; did you mean 'ssl-default-server-ciphers' maybe ?
```

Root cause as far as measurement can show it: **this 2.8.33 build does not implement that keyword**
(the bind variant is implemented, the server variant is not). A project brief stated that the
directive is documented in 2.8; the build tested here disagrees. A partial read of the published
2.8 and 3.0 configuration manuals (only about the first 7% of each page was read verbatim; the rest
was summarised) is consistent with the build, listing the server keyword only for 3.0, but that is
**not verified**. If you believe a different 2.8 build accepts it, run `diagnose` on that image: the
harness classifies this as `unknown_directive` and keeps the exact line.

## 4. nginx on OpenSSL 3.0 has no ML-KEM

`nginx:1.25` and `nginx:1.27` link OpenSSL 3.0.x. They reject a config that names the hybrid group:

```text
nginx: [emerg] SSL_CTX_set1_curves_list("X25519MLKEM768:X25519:prime256v1") failed
(SSL: error:0A080106:SSL routines::passed invalid argument:group 'X25519MLKEM768' cannot be set)
```

The harness records this as an **image limitation**: the verdicts are `CONFIG_VALIDATION_ERROR` (with
category `tls_library_limitation`) together with `IMAGE_CAPABILITY_MISSING`, because the capability
probe fails for the same reason. A config with no explicit list starts on those images, and gets the
verdict `IMAGE_CAPABILITY_MISSING` plus `CLASSICAL_FALLBACK_PRESERVED`: it works, just without hybrid.
`nginx:1.29` (OpenSSL 3.5.5) negotiates hybrid.

## 5. Group order: nginx follows the client by default, HAProxy follows the server

Reordering the server's group list so classical groups come first (`classical-first`) has a different
effect on the two gateways, **measured** on 2026-12-09 (arm64 Docker host) against:

- `nginx@sha256:1881968aff6f7cdcc4b888c00a11f4ce241ad7ec957e0cb4a9e19e93a3ff87ea` (nginx 1.29.8, OpenSSL 3.5.5)
- `haproxy@sha256:1333a4043a1ede2a5573958dc4cd640248c14f67d046b4db25b7d089ab0dc30f` (HAProxy 3.2.28, OpenSSL 3.5.9)
- client: `pqgh-client:0.1`, OpenSSL 3.5.10, profile `browser-like` (offers `X25519MLKEM768` first)

| Config | `browser-like` negotiates, baseline | after `classical-first` |
|---|---|---|
| nginx, default | `X25519MLKEM768` | `X25519MLKEM768` (no change) |
| nginx, `ssl_prefer_server_ciphers on;` | `X25519MLKEM768` | `X25519` (changed) |
| HAProxy, default | `X25519MLKEM768` | `X25519` (changed) |
| HAProxy, `ssl-default-bind-options prefer-client-ciphers` | `X25519MLKEM768` | `X25519MLKEM768` (no change) |

nginx follows the client's group order unless it is told to prefer the server's; HAProxy follows the
server's order unless it is told to prefer the client's. Both flips were observed, so the mechanism
is measured, not inferred. Consequence: on a default nginx, listing a classical group before the PQ
group does **not** stop a hybrid-capable client from getting hybrid, and the harness reports that
cell as `NOT_DETECTED`. It is a statement about the config as written, not about nginx in general.

**Caveat: one client.** Every result above used a single client (OpenSSL 3.5.10) that offers the
hybrid group first. A client that offers a classical group first would behave differently under
client preference. These tests are in `tests/integration/test_mutation_scopes.py`.

## 6. Started is not the same as negotiating

The harness separates the two on purpose: the syntax check, the start, and each client's handshake
are separate steps with separate verdicts. Examples in the bundle:

- `nginx-tls12-only-no-pq`: starts, classical fallback works, but `PQ_HYBRID_NOT_NEGOTIATED`
  because TLS 1.2 cannot carry a hybrid group.
- `nginx-classical-only`: starts and negotiates, with no PQ group listed.
- `nginx-hybrid-default`: has no group list at all and still negotiates hybrid on nginx 1.29,
  because the OpenSSL 3.5 default includes it. A config reader would not predict that.

What is **not** separated yet: client offers versus server policy when a real browser is involved,
upstream and CDN behaviour, and group-ordering effects across client libraries (see
[mutations.md](mutations.md)). Those need clients other than OpenSSL and more topology.

The same facts are recorded with image digests in
`src/pq_gateway_harness/knowledge/official_images.json` (re-measured 2026-12-09 with
`tools/record_official_image_facts.py`) and are what [diagnostics](diagnostics.md) compares against.

## 7. Which hybrid groups the client image can offer (measured 2026-12-10)

The harness does not assume which OpenSSL release added which group; it asks the build it ships.
`openssl list -tls-groups` inside the client image `pqgh-client:0.1` (OpenSSL 3.5.10), real output:

```text
secp256r1:secp384r1:secp521r1:x25519:x448:brainpoolP256r1tls13:brainpoolP384r1tls13:brainpoolP512r1tls13:ffdhe2048:ffdhe3072:ffdhe4096:ffdhe6144:ffdhe8192:MLKEM512:MLKEM768:MLKEM1024:SecP256r1MLKEM768:X25519MLKEM768:SecP384r1MLKEM1024
```

For contrast, the same command on the development host's own OpenSSL 4.0.3 (not used by the harness)
lists two more entries, `curveSM2` and `curveSM2MLKEM768`, so the group set differs between builds and
the client image is the only list that matters for results:

```text
secp256r1:secp384r1:secp521r1:x25519:x448:brainpoolP256r1tls13:brainpoolP384r1tls13:brainpoolP512r1tls13:curveSM2:ffdhe2048:ffdhe3072:ffdhe4096:ffdhe6144:ffdhe8192:MLKEM512:MLKEM768:MLKEM1024:SecP256r1MLKEM768:X25519MLKEM768:SecP384r1MLKEM1024:curveSM2MLKEM768
```

Listing a group is not offering it. Each group below was offered by a one-group client profile and the
ClientHello was parsed to check it carried that group and a key share for it (`offer_verified`). Each
was also served by the gateway images (MEASURED, a handshake that completed with that group in the
ServerHello `key_share`):

| Group | Client image lists it | ClientHello carried it | nginx 1.29 (OpenSSL 3.5.5) | HAProxy 3.2 (OpenSSL 3.5.9) |
|---|---|---|---|---|
| `X25519MLKEM768` | yes | yes | served | served |
| `SecP256r1MLKEM768` | yes | yes | served | served |
| `SecP384r1MLKEM1024` | yes | yes | served | served |
| `MLKEM1024` (pure) | yes | yes | served | served |

What this does not show: other image versions, other TLS libraries (BoringSSL, AWS-LC, wolfSSL), or any
real client. The obsolete `X25519Kyber768Draft00` (0x6399) is not in the client's list, so the harness
cannot offer it and has not observed a server negotiating it; policies flag it from the config text and,
if a server ever returned it, from the ServerHello. That second path is covered by unit tests with a
constructed outcome, not by a live handshake.

## 8. CVE-2026-2673 and the `DEFAULT` keyword (measured 2026-12-10)

Full records: [docs/experiments/01-cve-2026-2673.md](experiments/01-cve-2026-2673.md) and `02`. Client: OpenSSL 3.5.10,
profile `hybrid-deferred` (supports `X25519MLKEM768`, sends only an `X25519` key share), offers verified against
the ClientHello.

| Server | OpenSSL | group list | HelloRetryRequest | final group |
|---|---|---|---|---|
| `openssl s_server`, upstream build | 3.5.5 | `DEFAULT` | no | `X25519` |
| `openssl s_server`, upstream build | 3.5.6 | `DEFAULT` | yes | `X25519MLKEM768` |
| nginx 1.29.8 image | Debian 3.5.5-1~deb13u2 | `DEFAULT` | yes | `X25519MLKEM768` |
| HAProxy 3.2.28 image | Debian 3.5.9-1~deb13u1 | `DEFAULT` | yes | `X25519MLKEM768` |
| all four | | none (default) | yes | `X25519MLKEM768` |
| all four | | flat list `X25519MLKEM768:X25519` | no | `X25519` |

- The behaviour in the OpenSSL advisory reproduces on an unpatched upstream 3.5.5 and not on 3.5.6.
- The pinned nginx image reports OpenSSL 3.5.5, below the fixed 3.5.6, and does **not** show it. A version
  number below 3.5.6 does not by itself mean a gateway image shows the behaviour; Debian lists the fix in
  `3.5.5-1~deb13u2`. The harness reports such a case as `POSSIBLE` (low confidence) until a client that defers
  its hybrid key share has been run, and as `NOT_EXHIBITED` when that client got a retry.
- nginx and HAProxy were not run on an unpatched upstream 3.5.5, so the symptom is measured on `s_server` only.
- A flat group list gives a deferring client `X25519` with no retry on every server tested, including the fixed
  build. A client that sends a hybrid key share (as the harness's `browser-like` does) is not affected.
