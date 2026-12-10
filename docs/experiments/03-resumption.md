# Experiment 3: resumption

## Hypothesis

A session saved after a full hybrid handshake can be resumed, and the resumed handshake reports its protocol,
group and whether a key exchange took place. No hypothesis is made about key-schedule contents; only what the
trace shows is recorded.

## Setup

nginx 1.29.8 and HAProxy 3.2.28 images (digests in the index), default configs (no group list). Client profile
`hybrid-eager`, `-alpn http/1.1`. Step 1: a full handshake with `-sess_out`, sending a short HTTP request and
`-ign_eof` so the client stays connected to receive the server's NewSessionTicket messages. Step 2: a second
client container with `-sess_in` on the saved file. `s_client -trace` for both. (A first attempt without
`-ign_eof` saved no session because the client closed before the tickets arrived; that was the client, not the
server, and is not a result.)

## Raw output

`evidence/exp3/`: `<server>__full.client-trace.txt`, `<server>__resumed.client-trace.txt`, server logs and
`results.json` (messages and extensions per hello).

## Result: MEASURED

Both gateways, identical in every field listed:

| | Full handshake | Resumed handshake |
|---|---|---|
| Client's summary line | `New, TLSv1.3, Cipher is TLS_AES_256_GCM_SHA384` | `Reused, TLSv1.3, Cipher is TLS_AES_256_GCM_SHA384` |
| `Negotiated TLS1.3 group` printed | `X25519MLKEM768` | `X25519MLKEM768` |
| NewSessionTickets received | 2 | 1 |
| ClientHello extensions of note | `key_share` (`X25519MLKEM768`, `X25519`), `psk_key_exchange_modes` | the same, plus `psk` |
| `psk_key_exchange_modes` offered | `psk_dhe_ke` | `psk_dhe_ke` |
| ServerHello extensions | `supported_versions`, `key_share` (`X25519MLKEM768`) | `supported_versions`, `key_share` (`X25519MLKEM768`), `psk` |
| HRR | no | no |

So the resumed session reports TLS 1.3, reused, and the same group. The ClientHello offered only the
`psk_dhe_ke` mode, and the ServerHello that accepted the PSK also carried an `X25519MLKEM768` key share, which
means a hybrid key exchange appeared in the resumed handshake's messages. The saved session files were 1,697
bytes (nginx) and 1,722 bytes (HAProxy).

## Limits

Only message presence and the printed summary were observed. I did not inspect the key schedule, the secrets,
or whether the PSK and the hybrid secret are combined; do not read that into this result. One client, one run,
tickets accepted immediately after issue, no ticket-lifetime or cross-server test.
