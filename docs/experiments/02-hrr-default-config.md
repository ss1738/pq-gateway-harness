# Experiment 2: the HelloRetryRequest path on a default config

## Hypothesis

With no group list in the server config, a client that supports a hybrid group but sends only an X25519
key share gets an HRR and finishes with the hybrid group.

## Setup

As [Experiment 1](01-cve-2026-2673.md), with no group list: nginx 1.29.8 (no `ssl_ecdh_curve`), HAProxy 3.2.28
(no `ssl-default-bind-curves`), upstream `s_server` 3.5.5 and 3.5.6 (no `-groups`). Client profiles
`hybrid-deferred` and `hybrid-eager`, offers verified against the first ClientHello. Configs in
`evidence/exp2/*.config.txt`.

## Raw output

`evidence/exp2/`: client traces, server logs, configs and `results.json`.

## Result: MEASURED

| Server | Deferred client: HRR | Deferred client: final group | Eager client: HRR | Eager client: final group |
|---|---|---|---|---|
| nginx 1.29.8 | yes | `X25519MLKEM768` | no | `X25519MLKEM768` |
| HAProxy 3.2.28 | yes | `X25519MLKEM768` | no | `X25519MLKEM768` |
| s_server 3.5.5 upstream | yes | `X25519MLKEM768` | no | `X25519MLKEM768` |
| s_server 3.5.6 upstream | yes | `X25519MLKEM768` | no | `X25519MLKEM768` |

The hypothesis held on all four. The HRR names `X25519MLKEM768`, the client retries with that share, and
the final ServerHello selects it. The unpatched upstream 3.5.5 also does this on a default list; only the
`DEFAULT` keyword breaks it (Experiment 1).

## Limits

One client, one run per probe, handshake only (no application data). "Default" means the TLS library's
built-in group list; it is not a statement about any distribution's or version's defaults beyond these builds.
