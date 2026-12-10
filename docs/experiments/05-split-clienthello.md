# Experiment 5: a ClientHello split across TCP segments

**Result: MEASURED. The hypothesis held.** Both pinned gateways completed every handshake when the hybrid-first
ClientHello reached them in 2 or 3 TCP segments, with the same group as the unsegmented control and no
HelloRetryRequest. The only failures were the ones I forced with a deliberately broken proxy, which simulates a
failure and measures nothing about any real device. The harness itself was **not** run through any of this, so
nothing here shows that the harness catches a middlebox failure.

## Why

The Cloudflare post "Automatic Key Exchange for origins" (read 2026-12-10) says an `X25519MLKEM768` key share is
1,216 bytes against 32 for X25519, "pushing the ClientHello past a single network packet", that "some legacy
middleboxes and origin servers can fail when receiving ClientHello messages split across multiple packets", and
that in their earlier study "around 0.34% of scanned origins failed to complete the TLS handshake when receiving a
post-quantum keyshare first". It lists "legacy middleboxes, firewalls, or server buffers dropping multi-packet
payloads or failing to reassemble a ClientHello split across TCP segments" as typical causes. This experiment asks
only whether the two pinned gateways, as servers, reassemble a split hybrid ClientHello.

## Hypothesis

nginx 1.29.8 and HAProxy 3.2.28 (the pinned images) complete a TLS 1.3 handshake with the same group and no
HelloRetryRequest when a hybrid-first ClientHello arrives in 2 or more TCP segments, as they do unsegmented.

## Setup

- Gateways: `images.lock.json` digests, `--network none`, default group lists (no group directive), the configs in
  `evidence/exp5/{nginx,haproxy}.config.txt`. OpenSSL in them: 3.5.5 (Debian build) and 3.5.9
  ([README](README.md)). The HAProxy config has `timeout client 5s`.
- Helper container `pqexp-netlab:1` ([Dockerfile](build/Dockerfile.netlab), versions and ids in
  [evidence/netlab-image.txt](evidence/netlab-image.txt)): joins the gateway's network namespace and runs `tcpdump`,
  the proxy ([tools/netlab/proxy.py](../../tools/netlab/proxy.py)) and the client. Docker Desktop, kernel
  6.10.14-linuxkit, arm64.
- Client: `openssl s_client` 3.5.10 with the argv of two profiles: `hybrid-eager` (groups
  `X25519MLKEM768, X25519`; key shares `X25519MLKEM768, X25519`; this is the hybrid-first profile) and
  `hybrid-deferred` (same groups, key share `X25519` only; a small hello used as a size control). The
  ClientHello is **1,480 bytes on the wire** for `hybrid-eager` and **260 bytes** for `hybrid-deferred`, measured in
  the packet capture. `offer_verified` was checked from the client's own trace for every run.
- Paths, each run 3 times per gateway and profile (120 handshakes in total):

| Path | What it does |
|---|---|
| `direct` | control: client to gateway |
| `proxy-passthrough` | control: through the proxy, record forwarded in one write |
| `split-at-1`, `split-at-5`, `split-at-100` | the proxy cuts the first TLS record after 1, 5 or 100 bytes, 100 ms between pieces |
| `split-at-100-and-600` | three pieces |
| `mss-536` | no proxy; `iptables` TCPMSS clamp to 536 only |
| `mss-536-offload-off` | the clamp plus TSO/GSO/GRO turned off on `lo` |
| `mtu-576-offload-off` | loopback MTU 576 plus offload off |
| `simulated-no-reassembly` | **simulated** broken box: forwards the first 100 bytes, discards the rest |

- Evidence: `evidence/exp5/results.json` (every run), `summary.md` (one line per cell), `raw/` (client trace, packet
  capture, proxy log and tcpdump output of repetition 1 of every cell), `{nginx,haproxy}.server.log`. Segments were
  counted from the capture by `tools/netlab/pcap_flights.py`, which reads the pcap, not from the proxy's own log.
- Driver: `.venv/bin/python3 tools/run_network_experiments.py exp5` (about 6 minutes).

## Results

For `hybrid-eager`, identical for nginx and HAProxy. "Segments at the gateway" is the number of TCP data segments
that carried the first 1,480-byte record, counted on the leg that ends at the gateway's port.

| Path | Segments at the gateway | Handshakes ok | HRR | Final group |
|---|---|---|---|---|
| direct | 1 | 3/3 | 0 | `X25519MLKEM768` |
| proxy-passthrough | 1 | 3/3 | 0 | `X25519MLKEM768` |
| split-at-1 (1 + 1,479 bytes) | 2 | 3/3 | 0 | `X25519MLKEM768` |
| split-at-5 | 2 | 3/3 | 0 | `X25519MLKEM768` |
| split-at-100 (100 + 1,380 bytes, +104 ms) | 2 | 3/3 | 0 | `X25519MLKEM768` |
| split-at-100-and-600 (100 + 500 + 880) | 3 | 3/3 | 0 | `X25519MLKEM768` |
| mss-536 (clamp only) | **1** | 3/3 | 0 | `X25519MLKEM768` |
| mss-536-offload-off (524 + 524 + 432) | 3 | 3/3 | 0 | `X25519MLKEM768` |
| mtu-576-offload-off (524 + 524 + 432) | 3 | 3/3 | 0 | `X25519MLKEM768` |
| simulated-no-reassembly | incomplete | 0/3 | 0 | none |

`hybrid-deferred` (260-byte hello) gave 3/3 handshakes on every path except the simulated failure, with an HRR
in every run (it sends no hybrid share, so the server asks for one) and the final group `X25519MLKEM768`. Its hello
stayed in 1 segment at MSS 536 and in 2 segments where the proxy cut it. 108 of the 120 runs completed; the 12 that
did not are the simulated-failure runs, and no run on any other path failed.

Three things worth stating plainly:

1. **The MSS clamp alone did not segment anything on loopback.** Both SYNs carried MSS 536 (the capture shows it),
   but the capture still holds one 1,480-byte segment, because the kernel keeps the packet whole as a GSO
   super-segment on `lo`. Only after turning TSO/GSO/GRO off did the kernel split it into 524, 524 and 432 bytes.
   Setting a small MSS or MTU on loopback without that step would have looked like a pass that tested nothing.
2. **What the simulated failure looks like.** nginx kept waiting: the client (`timeout 12`) was killed with exit code
   124 and no error text, and nginx logged `peer closed connection in SSL handshake` (about every 14 to 15 seconds, which is the client's kill interval; I did not separately time nginx's own header timeout). HAProxy
   closed the connection at its 5 second client timeout (proxy log: the discarded bytes arrive at +5.0 s) and the
   client reported `unexpected eof while reading` (exit 1). The same fault produced two different symptoms, and
   neither names its cause. For nginx the client's trace was cut off when it was killed, so `offer_verified` was
   false in those 6 runs, which is the harness's own "not evaluated" case.
3. The proxy was harmless in the control: `proxy-passthrough` equals `direct`.

## Limits

- Loopback only. No real network, NAT, firewall, load balancer or IDS was involved, so nothing is measured about
  how any of those treat a split hello. The only "middlebox" is the short proxy I wrote and the simulated one is
  a fault I chose.
- One client (OpenSSL 3.5.10 `s_client`), two gateway builds, default configs, 3 repetitions per cell, one host.
  Timing between pieces was fixed at 100 ms; other gaps and other cut points were not tried.
- Whether a real path would segment a 1,480-byte hello depends on its MTU: at an Ethernet MTU of 1,500 the TCP
  payload limit is 1,460 bytes, so this hello would not fit in one segment. That is arithmetic from the measured
  size (INFERRED for any particular path), not a measurement of a path.
- The experiment says the servers reassembled the hello; it says nothing about the 0.34% figure, which is
  Cloudflare's measurement on the public internet.
- **The harness was not run through any of these paths.** Its probes talk to the gateway directly. This experiment
  therefore does not show that the harness catches middlebox failures, and it does not.
