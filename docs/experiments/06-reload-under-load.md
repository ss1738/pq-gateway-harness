# Experiment 6: a graceful reload under steady load

**Result: MEASURED. The hypothesis held.** Changing the group list and reloading gracefully changed the group of
new connections on both gateways with no failed connection among 47,407. The two gateways switch differently:
nginx served both lists for about 80 to 95 ms after the signal, HAProxy switched cleanly with a short gap.

## Hypothesis

After the group list is changed and the gateway is reloaded gracefully while clients keep connecting, connections
started after the reload get the new group, and no connection fails during the change. This is tested in both
directions (hybrid to classical, classical to hybrid) on nginx and HAProxy.

## Setup

- Gateways: the pinned images ([README](README.md)), `--network none`, one minimal TLS 1.3 server on port 8443.
  nginx runs `nginx -c /cfg/... -g "daemon off;"` (`worker_processes 1`); HAProxy runs the image's default
  master-worker mode (PID 1 is `haproxy -W -db -f ...`, printed in the results).
- Group lists: `ssl_ecdh_curve X25519MLKEM768:X25519` and `ssl_ecdh_curve X25519` for nginx;
  `ssl-default-bind-curves X25519MLKEM768:X25519` and `ssl-default-bind-curves X25519` for HAProxy. The full configs
  before and after are in `evidence/exp6/*.before.config.txt` and `*.after.config.txt`.
- Load and reload run in one helper container (`pqexp-netlab:1`, [evidence/netlab-image.txt](evidence/netlab-image.txt))
  that shares the gateway's network **and PID** namespaces, so a single clock timestamps every connection, the config
  write and the signal ([tools/netlab/reload_load.py](../../tools/netlab/reload_load.py)). Two threads each start
  `openssl s_client` 3.5.10 (`-groups X25519MLKEM768:X25519`, TLS 1.3 only) back to back, about 280 connections a
  second, for 14 s. At 5 s the script rewrites the config file in place, then sends `SIGHUP` (nginx) or `SIGUSR2`
  (HAProxy) to PID 1.
- The group of each connection is read from the client's own output: `Negotiated TLS1.3 group:` for the hybrid group
  and `Peer Temp Key: X25519` for X25519. My first version read only the first line and counted every X25519
  connection as an error; that run was discarded and the fix is in the driver.
- 3 repetitions per gateway and direction: 12 runs. Driver:
  `.venv/bin/python3 tools/run_network_experiments.py exp6` (about 3 minutes).
- Evidence: `evidence/exp6/results.json` (per run, including every 250 ms bucket), `summary.md`,
  `raw/*.connections.jsonl.gz` (one line per connection), `raw/*r1.server.log` (gateway logs with timestamps).

## Results

Every run: 0 connections without a group (`errors` 0), 0 connections that started more than 50 ms before the signal
with the new group, and 0 that started more than 500 ms after it with the old group. 47,407 connections in
total (3,740 to 4,134 per run). Counts per 250 ms bucket around the signal for repetition 1 (bucket label = seconds
from the signal; the signal falls at the start of bucket 0.0):

| gateway, change | -0.5 | -0.25 | 0.0 | 0.25 | 0.5 |
|---|---|---|---|---|---|
| nginx hybrid to classical | 74 hybrid | 74 hybrid | 8 hybrid, 66 X25519 | 74 X25519 | 74 X25519 |
| nginx classical to hybrid | 74 X25519 | 72 X25519 | 9 X25519, 63 hybrid | 72 hybrid | 73 hybrid |
| HAProxy hybrid to classical | 72 hybrid | 70 hybrid | 16 hybrid, 52 X25519 | 74 X25519 | 72 X25519 |
| HAProxy classical to hybrid | 68 X25519 | 66 X25519 | 14 X25519, 56 hybrid | 68 hybrid | 68 hybrid |

Switch timing, by the time each client process started (all 12 runs in `summary.md`):

| | last old-group start after the signal | first new-group start after the signal | both groups served |
|---|---|---|---|
| nginx (6 runs) | 82 to 96 ms | 0.6 to 5.1 ms | 82 to 95 ms |
| HAProxy (6 runs) | 35 to 57 ms | 43 to 66 ms | none; the new group started 7 to 9 ms after the last old one |

The gateway logs agree with the order of events. nginx (r1): `signal 1 (SIGHUP) received from 30, reconfiguring`,
a new worker started 1 ms later, and the old worker's `SIGCHLD` about 130 ms after the signal. HAProxy (r1):
`Reloading HAProxy`, `Loading success.` 66 ms later, `Former worker (8) exited` 7 ms after that.

## Limits

- **Time resolution.** Timestamps are when each client process started, before the TCP connect. The median
  connection took 6.7 to 7.4 ms in total and the 99th percentile 7.6 to 14.7 ms, so the start-to-handshake
  uncertainty is at most a few milliseconds to about 15 ms. The 250 ms buckets are far coarser than that; the
  millisecond figures in the second table are good to roughly that margin, not better.
- **Only new connections.** Connections that were already open when the config changed were not tested, so nothing
  here says what group an established connection or a resumed session keeps.
- Loopback, one client, two threads (about 280 connections a second), one config directive changed, 14 s runs, one
  host, one gateway build each. HAProxy's 5 s timeouts and nginx's single worker are choices of this test config.
- It shows the group list took effect after a graceful reload. It does not show what happens with a reload that
  fails to parse, with `nginx -s reload` from a different shell, or under a different load.
