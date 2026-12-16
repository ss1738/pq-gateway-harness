# Origin-leg TLS

A hybrid handshake on the client side of an edge does not show what the edge negotiated with the
origin. Experiment 4 measured the split by hand: a hybrid nginx or HAProxy edge in front of a
classical-only nginx origin completed the client handshake as `X25519MLKEM768` and the upstream
handshake as `X25519`. This page is the harness feature that records that hop.

## What it does

When a manifest names an `origin`, or `run --origin-config` is given, the harness:

1. starts the origin with `--network none`;
2. starts the edge in the origin's network namespace (`--network container:<origin>`);
3. probes the edge with the selected client profiles, as usual;
4. sends one HTTP request through the edge;
5. reads the origin gateway's log for the negotiated group.

The origin group is **observed in the origin log lines written after the request through the edge**.
Readiness probes can already have written a group line, especially with HAProxy. Those earlier lines
are not used. The group is never inferred from the origin config. If the log gains no group after
the request, the verdict is `ORIGIN_LEG_NOT_OBSERVED`.

`http_through_edge` is true only when the client transcript contains a 2xx HTTP status line.

A direct handshake from the shared namespace to the origin is also saved. That probe is labelled as
**not** the edge-to-origin ClientHello. The edge-to-origin ClientHello is still not captured.

## How to run it

```bash
pq-gateway-harness run configs/origin --image nginx:1.29 --image haproxy:3.2
```

Or attach one origin to every edge that does not already name one:

```bash
pq-gateway-harness run ./my-edge.conf --image nginx:1.29 \
  --origin-config ./my-origin.conf
```

Manifest form:

```yaml
configs:
  - id: edge
    path: nginx-edge-hybrid.conf
    gateway: nginx
    origin:
      path: nginx-origin-classical.conf
      gateway: nginx
      port: 9443
```

The edge config must proxy to `127.0.0.1` (or a name mapped with `add_hosts:`) on the origin's TLS
port. The origin config must log the negotiated group. The synthetic configs in `configs/origin/`
show one nginx format (`group=$ssl_curve`) and one HAProxy format (`group=%[ssl_fc_curve]`).

## Verdicts

These appear only when an origin was named.

| Verdict | Means | Does not mean |
|---|---|---|
| `ORIGIN_START_FAILED` | The origin config did not start, so the origin leg was not tested. | That the edge config is at fault. |
| `ORIGIN_LEG_HYBRID` | The origin log reported a hybrid group. | That every request, or the edge-to-origin ClientHello, used that group. |
| `ORIGIN_LEG_NOT_HYBRID` | The origin log reported a classical group. | That this is a bug; a classical origin can be intended. |
| `ORIGIN_LEG_NOT_OBSERVED` | The origin started, but its log did not contain a negotiated group. | That the origin used a classical group. The config was not used as a substitute. |
| `CLIENT_HYBRID_ORIGIN_NOT_HYBRID` | A client handshake used a hybrid group, and the origin log reported a classical group. | Anything about Cloudflare, a CDN, or a production path. |

`PQ_HYBRID_NEGOTIATED` still means only the client-to-edge handshake.

## Limits

- nginx and HAProxy only. Other reverse proxies, CDNs and Cloudflare Tunnel are out of scope.
- The generated OpenSSL clients are not browsers.
- Loopback only. No NAT, firewall or path MTU below the Docker bridge.
- Upstream certificates are not verified in the synthetic configs (`proxy_ssl_verify off` /
  `verify none`).
- One HTTP request after the client probes. Reloads, retries and session resumption on the origin
  hop are not covered.
- Cloudflare Tunnel can carry post-quantum key exchange on the browser-to-Cloudflare hop. It does
  not report the Cloudflare-to-origin hop, and it does not run this harness.

See [experiments/04-edge-hybrid-origin-classical.md](experiments/04-edge-hybrid-origin-classical.md)
for the hand-run measurement this feature is built from.
