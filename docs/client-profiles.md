# Client profiles

A client profile declares **what a TLS client offers**. The harness turns the declaration into an
`openssl s_client` command (OpenSSL 3.5), completes a real TLS handshake with the gateway, and then
checks the ClientHello that was actually sent against the declaration.

These are **deterministic generated profiles**. They are not recordings of real browsers or SDKs:
the ClientHello bytes are produced by OpenSSL from the declared offer, so extension order, GREASE,
padding and other details differ from any real client. Replaying recorded ClientHello bytes is a
separate, not yet implemented profile source (`recorded-clienthello`, see [roadmap](roadmap.md)).
The `source` field exists so the two can never be confused in a result.

## Built-in profiles

| Profile | TLS | Groups offered, in order | Key shares | Answers |
|---|---|---|---|---|
| `browser-like` | 1.3 | `X25519MLKEM768`, `X25519`, `P-256`, `P-384` | `X25519MLKEM768`, `X25519` | Does a client that prefers hybrid and can fall back get hybrid? |
| `pq-only` | 1.3 | `X25519MLKEM768` | `X25519MLKEM768` | Can the gateway do hybrid at all? It fails (alert) if it cannot, so it is distinct from `browser-like`, which would quietly fall back. |
| `classical-only` | 1.3 | `X25519`, `P-256`, `P-384` | `X25519` | Does a safe classical handshake still complete? This profile alone decides `CLASSICAL_FALLBACK_*`. |
| `tls12-only` | 1.2 | `X25519`, `P-256` | none (TLS 1.3 notion) | Does the gateway accept or refuse TLS 1.2? Hybrid groups do not exist in TLS 1.2, so this profile never supports a PQ verdict. |
| `legacy` | 1.2 | `P-256`, `P-384`; cipher `ECDHE-RSA-AES128-GCM-SHA256` | none | A conservative old client. |

Built in but not in the default matrix (run them with `--client-profile`, or they are added by a
`--policy`). The four `kex-*` profiles each offer exactly one group, with a key share for it, so a
handshake shows whether a gateway can serve that group at all. Each was offer-verified and served by
nginx 1.29 and HAProxy 3.2 on 2026-12-10 (`docs/known-issues.md` section 7). The two `*-offer` profiles
belong to [policies](policies.md).

| Profile | Groups offered, in order | Key shares |
|---|---|---|
| `kex-x25519mlkem768` | `X25519MLKEM768` | `X25519MLKEM768` |
| `kex-secp256r1mlkem768` | `SecP256r1MLKEM768` | `SecP256r1MLKEM768` |
| `kex-secp384r1mlkem1024` | `SecP384r1MLKEM1024` | `SecP384r1MLKEM1024` |
| `kex-mlkem1024` | `MLKEM1024` | `MLKEM1024` |
| `hybrid-deferred` | `X25519MLKEM768`, `X25519` | `X25519` only |

`hybrid-deferred` supports the hybrid group but predicts only a classical key share, so a server must ask for the
hybrid group with a HelloRetryRequest. It is how the `DEFAULT` keyword finding is observed
([experiments](experiments/01-cve-2026-2673.md)); it does not model any real client.
| `fips-hybrid-offer` | `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`, `X25519MLKEM768`, `secp256r1`, `secp384r1` | the first two |
| `cnsa-kex-offer` | `MLKEM1024`, `SecP384r1MLKEM1024`, `X25519MLKEM768`, `SecP256r1MLKEM768`, `secp384r1` | the first two |

A group the client build cannot offer gets no profile. All four the shipped client image lists were
verified; if you rebuild the client on another OpenSSL, run `openssl list -tls-groups` in it first.

`pq-only` and `browser-like` both offer a hybrid group; only the first demands it. That difference is
what lets the harness tell "the gateway cannot negotiate hybrid" from "the gateway chose classical
although hybrid was offered".

Print them, with the generated commands: `pq-gateway-harness profiles --verbose`.

## Definition format (schema version 1)

One YAML file per profile.

```yaml
schema_version: 1            # required; this document describes 1
id: browser-like             # required; lower-case kebab-case; unique
version: 1                   # required; integer, bump it when the offer changes
source: generated-profile    # default; "recorded-clienthello" is reserved and rejected for now
description: "..."           # required
tls_versions: [TLS1.3]       # required; from TLS1.2, TLS1.3
groups:                      # offer order; required for TLS 1.3 profiles
  - X25519MLKEM768
  - X25519
key_shares: [X25519MLKEM768] # groups sent with a key share (TLS 1.3 only); default: the first group
alpn: [http/1.1]             # optional
tls13_ciphersuites: []       # optional, OpenSSL names
tls12_ciphers: []            # optional, OpenSSL names
server_name: app.test        # optional SNI
```

Validation is strict and the message names the file and field: unknown keys, bad ids, duplicate
groups, `key_shares` outside `groups`, empty or unknown TLS versions, and wrong `schema_version` are
all errors. Group names may not contain `:` or `*`, so a profile cannot inject extra arguments.

## Adding a profile

1. Create `my-profiles/p256-only.yaml` with the fields above.
2. `pq-gateway-harness profiles --profiles-dir my-profiles` validates it and prints the command.
3. `pq-gateway-harness run configs/ --profiles-dir my-profiles --client-profile p256-only`.
   Or add `profile_dirs: [my-profiles]` to `.pq-gateway-harness.yaml`.

No code changes. A user profile may not reuse a built-in `id`. Built-in profiles live in
`src/pq_gateway_harness/clients/definitions/`.

## What is recorded for each handshake

Each handshake produces a record in the manifest and a file `handshakes/<key>.<profile>.json`:

| Field | Meaning |
|---|---|
| `client_profile` | The exact offer: profile id and version, source, TLS versions, groups in order, key shares, and the generated `argv`. |
| `observed.client_sent` | What the ClientHello actually carried, parsed from the client's own trace: TLS versions, groups, key shares. |
| `offer_verified` | `true` if the sent hello equals the declaration, `false` with `offer_problems` if not, `null` if no ClientHello was seen. |
| `observed.negotiated_tls_version`, `negotiated_group` | What the client library reports for the completed handshake. |
| `observed.server_selected_group` | The group in the ServerHello `key_share` (TLS 1.3): the server's own selection on the wire. |
| `observed.handshake_ok`, `alert`, `error` | Outcome, TLS alert number, and the library error text. |
| `explanation` | A short plain-language reason: what was offered, what the gateway did, and why that does or does not show PQ. |
| `supports` | The verdicts this single handshake is evidence for (see below). |
| `evidence` | Paths to the raw client transcript and the gateway log, and the client exit code. |

`offer_verified` matters because OpenSSL silently drops groups it does not know. A profile that
declares a group the client cannot send would otherwise look like it was tested. A run never claims a
negotiation outcome from configuration text: every `PQ_*` verdict comes from an observed handshake.

## What a handshake supports

`supports` is deliberately narrow:

- hybrid group selected: `PQ_HYBRID_NEGOTIATED`
- hybrid offered, handshake completed with a classical group, or failed: `PQ_HYBRID_NOT_NEGOTIATED`
- `classical-only` completed: `CLASSICAL_FALLBACK_PRESERVED`; refused or reset after connecting:
  `CLASSICAL_FALLBACK_NOT_PRESERVED`; never reached the gateway: `CLASSICAL_FALLBACK_NOT_TESTED`
- `tls12-only` and `legacy`: nothing. Their result is a TLS-version observation: accepted (with the
  group used) or refused (with the alert, usually 70 `protocol_version`).

The run-level verdict is decided from all handshakes plus the capability probe; see
[result-schema.md](result-schema.md).

## Limits

`browser-like` is a deterministic OpenSSL-based client profile. It is not a browser-compatibility
certification and is not byte-identical to Chrome, Firefox, Safari or any other real browser.

The profiles do not model a real browser's full ClientHello, other TLS libraries, certificate
selection, session resumption or 0-RTT. A server that treats an OpenSSL ClientHello differently from a
browser's would not be distinguished here.
