# Experiment 7: ClientHello size and the number of key shares

**Result: MEASURED.** Hello size follows the key shares, both gateways completed all 60 handshakes, and a hybrid
share is needed in the first hello to avoid a HelloRetryRequest. The built-in `browser-like` profile matches one
captured Chrome ClientHello in its groups and real key shares, and is 511 bytes smaller than it.

## Hypotheses

1. The ClientHello grows by the size of each extra key share, so one, two and four shares give clearly different sizes.
2. nginx and HAProxy (default configs) complete the handshake with `X25519MLKEM768` for each of them, with an HRR
   only when the first hello carries no hybrid share.
3. At a real Ethernet MTU (1500) the larger hellos need more than one TCP segment.

## Setup

- Gateways: pinned images, default configs, `--network none` ([README](README.md)). Helper container and capture as in
  [Experiment 5](05-split-clienthello.md) (`pqexp-netlab:1`, `tcpdump`, [evidence/netlab-image.txt](evidence/netlab-image.txt)).
- Client: `openssl s_client` 3.5.10. Profiles (argv verified against the client's own first hello, `offer_verified`
  true in all 60 runs):

| Profile | Groups offered | Key shares sent |
|---|---|---|
| `hybrid-deferred` | `X25519MLKEM768`, `X25519` | `X25519` |
| `ks1-hybrid` | `X25519MLKEM768`, `X25519` | `X25519MLKEM768` |
| `hybrid-eager` | `X25519MLKEM768`, `X25519` | `X25519MLKEM768`, `X25519` |
| `browser-like` (built in) | `X25519MLKEM768`, `X25519`, `secp256r1`, `secp384r1` | `X25519MLKEM768`, `X25519` |
| `ks4-large` | `X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`, `X25519` | all four |

- Two paths: `direct` (loopback, MTU 65536) and `mtu-1500-offload-off` (loopback MTU 1500 with TSO/GSO/GRO off, so
  the kernel segments as on Ethernet). 3 repetitions each: 5 profiles x 2 gateways x 2 paths x 3 = 60 runs.
- Hello size is read from the packet capture (TLS record, header included) and cross-checked against the client's own
  `ClientHello, Length=` line: they agree in every cell (wire = length + 9).
- Evidence: `evidence/exp7/results.json`, `summary.md`, `raw/` (client trace and capture of repetition 1 of every cell).
  Driver: `.venv/bin/python3 tools/run_network_experiments.py exp7`. Decoder: [tools/netlab/clienthello.py](../../tools/netlab/clienthello.py).

## Results

| Profile | Key shares (bytes) | Hello on the wire | Segments at MTU 1500 (sizes) | HRR | Group |
|---|---|---|---|---|---|
| `hybrid-deferred` | X25519 (32) | 260 | 1 | yes, 3/3 | `X25519MLKEM768` |
| `ks1-hybrid` | X25519MLKEM768 (1,216) | 1,444 | 1 (1,444) | no | `X25519MLKEM768` |
| `hybrid-eager` | + X25519 (32) | 1,480 | 2 (1,448 + 32) | no | `X25519MLKEM768` |
| `browser-like` | same two shares, 4 groups | 1,484 | 2 | no | `X25519MLKEM768` |
| `ks4-large` | 1,216 + 1,249 + 1,665 + 32 | 4,406 | 4 (1,448 x 3 + 62) | no | `X25519MLKEM768` |

Identical for nginx and HAProxy. All 60 runs completed (both paths), 0 failures.

- Adding the 32-byte X25519 share to the hybrid-only hello (1,444 to 1,480 bytes) moves it from one segment to two at
  MTU 1500, because a segment carries 1,448 bytes of payload on this path (measured; consistent with the 12-byte TCP timestamp option taking part of a 1,460-byte MSS, which I did not check in the capture).
  The 36 extra bytes are the whole difference.
- With four shares the servers chose `X25519MLKEM768`, the first of the client's shares, with no HRR.
- A hello with only an `X25519` share is small (260 bytes) and costs an HRR round trip to reach the hybrid group
  (Experiments 1 and 2).

## Which profile resembles a real browser?

I captured one browser ClientHello and read it. A throwaway nginx (the pinned image, default config) was started
with its port published on `127.0.0.1:18443` (a bridge network, the one deviation from `--network none`), a
packet capture ran in its namespace, and Chrome was pointed at `https://127.0.0.1:18443/` from a new tab through the
browser extension. It showed a certificate error, after sending its hello. Decoded output:
`evidence/exp7/browser/clienthello-decoded.json`; capture: `evidence/exp7/browser/chrome-and-curl.pcap`
(it also holds my readiness probe from `curl`, which is not a browser and is marked as such).

| | Chrome capture | `browser-like` | `hybrid-eager` |
|---|---|---|---|
| Hello bytes | 1,995 | 1,484 | 1,480 |
| Supported groups, in order | GREASE, `X25519MLKEM768`, `X25519`, `secp256r1`, `secp384r1` | `X25519MLKEM768`, `X25519`, `secp256r1`, `secp384r1` | `X25519MLKEM768`, `X25519` |
| Key shares | GREASE (1 B), `X25519MLKEM768` (1,216 B), `X25519` (32 B) | `X25519MLKEM768`, `X25519` (same sizes) | same |
| Cipher suites | 16 | 3 | 3 |
| Extensions | 18 (includes GREASE, ECH 282 B, an unidentified `0xca34` of 186 B) | 12 | 12 |

So `browser-like` matches this Chrome in its real group list (and order) and its two real key shares, which are the
parts that drive the key exchange, and `hybrid-eager` does not match the group list. Neither reproduces Chrome's
size: this hello is 511 bytes larger than `browser-like`'s, from the extra cipher suites, ECH, GREASE and other
extensions. Both profiles keep the hybrid share large enough to split at MTU 1500; Chrome's 1,995 bytes would too
(1,448 + 547 at the same MSS, which is arithmetic, not measured).

## Limits

- **One browser, one capture, one machine.** Chrome version: the installed app reports 159.0.8154.58
  (`defaults read`), which I assume is the browser the extension drove; the error page would not run JavaScript, so
  I could not read the user agent from the browser itself. Firefox and Safari were not captured, so nothing is said
  about them. The URL was an IP address, so Chrome sent no SNI; a hostname adds an SNI extension and some bytes.
- The comparison covers groups, key shares and size. TLS fingerprints, extension order, GREASE placement and ECH
  behaviour of `s_client` differ from Chrome's and were not matched.
- The segment counts at MTU 1500 are measured on loopback with offload off, not on a real link; real paths may
  have a smaller MTU, tunnels or options that change them.
- Servers were left on default group lists, so what `SecP256r1MLKEM768` or `SecP384r1MLKEM1024` would do if
  preferred is not covered.
