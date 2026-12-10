# Experiment 8: restart, reload and ticket-key rotation

**Result: MEASURED.** Whether a hybrid session resumes after a gateway restart or reload depends on how the ticket
keys are set up, not on the key exchange. Without an explicit ticket key every restart, and every reload except one
nginx case, made the gateway reject the saved session, and the client simply did a new full hybrid handshake. With an
explicit key file, resumption survived a restart and a reload, and rotation worked as long as the old key stayed in
the file.

## Hypotheses

1. A session ticket issued in a hybrid handshake is accepted after a gateway restart only if the ticket keys survive
   the restart; otherwise it is rejected and the client falls back to a full handshake.
2. Adding a new key and keeping the old one lets old tickets resume; dropping the old key makes them fail.
3. In every case the group is still `X25519MLKEM768` (resumed or not).

## Setup

- Gateways: the pinned images, `--network none`, TLS 1.3, default group lists, the config in
  `evidence/exp8/raw/*.config.txt` (repetition 1 of every case). Client: `openssl s_client` 3.5.10, profile
  `hybrid-eager`; the saved session is written with `-sess_out` after an HTTP request (so the server's ticket
  arrives) and replayed with `-sess_in`, as in [Experiment 3](03-resumption.md).
- Actions: `restart` is `docker restart -t 2` on the same container (the process is killed and started, the bind-mounted
  files persist); `reload` is `SIGHUP` (nginx) or `SIGUSR2` (HAProxy, master-worker); `restart-with-K2,K1` rewrites the
  config in place and restarts. Keys are 80 random bytes generated per repetition.
- Cases, each 3 repetitions: nginx and HAProxy with implicit keys (no ticket directive), nginx with
  `ssl_session_cache shared:SSL:1m`, an explicit key (`ssl_session_ticket_key` / `tls-ticket-keys`), rotation that
  keeps the old key, rotation that drops it, and a control with no change.
- HAProxy key files: it refused to start with one key, so every HAProxy file has three (see below). The run was
  first designed with the tracked key in slot 1 and showed HAProxy accepting a ticket after the key had been
  dropped; instead of guessing why I ran `exp8-haproxy-slots` (below) and moved the tracked key to slot 2. The
  first run's results are not in the evidence.
- Evidence: `evidence/exp8/results.json`, `summary.md`, `haproxy-key-slots.json`, `raw/` (full and resumption client
  traces, gateway logs, configs of repetition 1). Driver:
  `.venv/bin/python3 tools/run_network_experiments.py exp8` and `... exp8-haproxy-slots`.

## Results

"Accepted" means the client reported `Reused, TLSv1.3` and the ServerHello carried a `psk` extension. In every
case, accepted or not, the group the client reported was `X25519MLKEM768`, as for the first session.

| Gateway | Ticket keys | Action | Resumption |
|---|---|---|---|
| nginx | implicit | restart | rejected 3/3 |
| nginx | implicit | reload | rejected 3/3 |
| nginx | implicit + `ssl_session_cache shared:SSL:1m` | restart | rejected 3/3 |
| nginx | implicit + `ssl_session_cache shared:SSL:1m` | reload | **accepted 3/3** |
| nginx | explicit key | restart | accepted 3/3 |
| nginx | explicit key | reload | accepted 3/3 |
| nginx | explicit key, restart with `[K2, K1]` | restart | accepted 3/3 |
| nginx | explicit key, restart with `[K2]` | restart | rejected 3/3 |
| nginx | none | none (control) | accepted 3/3 |
| HAProxy | implicit | restart | rejected 3/3 |
| HAProxy | implicit | reload | rejected 3/3 |
| HAProxy | explicit | restart | accepted 3/3 |
| HAProxy | explicit | reload | accepted 3/3 |
| HAProxy | explicit, restart with the old key kept | restart | accepted 3/3 |
| HAProxy | explicit, restart with the old key dropped | restart | rejected 3/3 |
| HAProxy | none | none (control) | accepted 3/3 |
| HAProxy | a one-key file | none | **the container did not start** |

- **A rejected ticket is a slower handshake, not a failure.** The client received `New, TLSv1.3` and the same group.
  This experiment did not time it.
- **The nginx shared-cache case.** With `ssl_session_cache shared`, a reload kept the session valid and a restart
  did not. That fits the keys living in the shared memory zone, which a reload keeps and a restart loses, but I
  did not verify the mechanism in nginx's source or documentation.
- **HAProxy key file facts**, from the gateway's own output and `haproxy-key-slots.json`:
  1. a one-key file stops the container: `please supply at least 3 keys in the tls-tickets-file`;
  2. in a 3-key file, tickets issued under `[A1, A2, A3]` resumed after a restart with `[B1, A2, B3]`, with
     `[A3, A1, A2]` and with all three unchanged, and did **not** resume when only `A1` or only `A3` was kept (3
     repetitions each, 0/3 and 3/3). Only the key in slot 2 mattered, so it is the one that encrypted the ticket
     (INFERRED from the outcomes, not read in the source), and it may sit anywhere in the new file.

## Limits

- Loopback, one client, one ticket per session file, restarts of a container with persistent bind mounts. A real
  restart onto a new host, a replaced container or a fleet of gateways behind a load balancer (where each member needs
  the same keys) was not tested.
- Only the resumption outcome and group were measured. I did not measure how much slower a rejected ticket is, and
  I make no claim about key-schedule contents beyond the observed `psk` extension, as in Experiment 3.
- Ticket lifetimes, automatic key rotation timers and 0-RTT were not examined.
- The HAProxy slot result is for this build (3.2.28 on OpenSSL 3.5.9) and file format (80-byte base64 keys).
