# Experiment 4: hybrid at the edge, classical at the origin

## Hypothesis

A proxy that terminates hybrid TLS from a client and re-encrypts to a classical-only upstream negotiates a
hybrid group on the client leg and a classical group on the upstream leg.

## Setup

Both containers are offline. The origin is nginx 1.29.8 with `ssl_protocols TLSv1.3; ssl_ecdh_curve X25519;`
listening on 9443 and logging `$ssl_protocol $ssl_curve`. The edge shares the origin's network namespace
(`--network container:origin`), so `127.0.0.1:9443` reaches the origin and nothing else is reachable. Edge
variants: nginx 1.29.8 (`proxy_pass https://127.0.0.1:9443; proxy_ssl_verify off;`, group list
`X25519MLKEM768:X25519`) and HAProxy 3.2.28 (`ssl-default-bind-curves X25519MLKEM768:X25519`,
`server o 127.0.0.1:9443 ssl verify none`). Control: the same origin with no group list. Client: profile
`hybrid-eager`, `-alpn http/1.1`, an HTTP request sent through the edge. Configs in `evidence/exp4/*config.txt`.

The client leg is observed by the client (and by the nginx edge's own log). The upstream leg is observed only
through the origin's log line, which is nginx's report of the group it negotiated with the edge.

## Raw output

`evidence/exp4/`: client traces, edge and origin logs, configs, `results.json`.

## Result: MEASURED

| Edge | Origin | Client leg (client's report, ClientHello verified) | Upstream leg (origin's log) | Response reached the client |
|---|---|---|---|---|
| nginx | classical only | `X25519MLKEM768` (edge log agrees) | `X25519` | yes (`origin`) |
| HAProxy | classical only | `X25519MLKEM768` | `X25519` | yes |
| nginx | no list (control) | `X25519MLKEM768` | `X25519MLKEM768` | yes |
| HAProxy | no list (control) | `X25519MLKEM768` | `X25519MLKEM768` | yes |

The hypothesis held. The control shows the upstream leg can negotiate the hybrid group when the origin
allows it, so the classical result comes from the origin's configuration, not from the way the legs were
observed. Nothing in the proxy configs made the legs match.

## Limits

- The edge-to-origin ClientHello was not captured, so what the edges offered upstream is unrecorded; only the
  outcome is known. The HAProxy edge had no access log, so its client leg rests on the client's view.
- Upstream certificates were not verified. One client, one run per combination. TLS 1.3 only. Not a statement
  about any real deployment, only about these two proxies in this layout.
