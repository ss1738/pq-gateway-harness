# Gate check: the demo bundle and the hybrid-removal mutation

**Result: MEASURED**, 2026-12-10, one host (arm64 Docker Desktop), pinned images from `images.lock.json`
(nginx 1.29.8, HAProxy 3.2.28), client `pqgh-client:0.1`. Driver: `.venv/bin/python3 tools/run_gate_check.py`.
Raw outputs: [`../evidence/step4-gate/`](../evidence/step4-gate/) (every `pqgh gate` output with its exit
code, the run output, both manifests, the mutated configs and their diffs).

## Question

Does `pqgh gate` pass the shipped demo bundle, and fail a config whose hybrid group has been removed, for each
built-in policy? Policies describe observed key-exchange parameters only, not security or compliance.

## Setup

1. **Demo bundle.** `pqgh demo`, which evaluates `web-default` only. `gate` was run on that bundle once per
   policy; the three policies it did not evaluate are expected to exit 2.
2. **Mutation bundle.** The two demo configs, unchanged and with `hybrid-removal` applied (the diffs are in
   `mutated-configs/`), run together with all four policies and four profiles (the policy profiles are added
   automatically). Config ids are content hashes, so the table below maps them to file names from
   `manifest-mutated.json`.

## Results

Exit codes: 0 pass, 1 policy mismatch, 2 evidence missing.

| Bundle | `web-default` | `fips-hybrid` | `cnsa-kex` | `cnsa-kex-allow-hybrid` |
|---|---|---|---|---|
| Demo bundle | **0** (2 of 2 PASS, X25519MLKEM768) | 2 (policy not in the bundle) | 2 | 2 |
| Mutation bundle (2 original + 2 removed) | **1** | 1 | 1 | 1 |

Per config in the mutation bundle (observed group, gate verdict):

| Config | `web-default` | `fips-hybrid` | `cnsa-kex` | `cnsa-kex-allow-hybrid` |
|---|---|---|---|---|
| nginx original | X25519MLKEM768, PASS | X25519MLKEM768, FAIL | X25519MLKEM768, FAIL | X25519MLKEM768, FAIL |
| nginx hybrid removed | X25519, FAIL | secp256r1, FAIL | secp384r1, FAIL | secp384r1, FAIL |
| HAProxy original | X25519MLKEM768, PASS | X25519MLKEM768, FAIL | X25519MLKEM768, FAIL | X25519MLKEM768, FAIL |
| HAProxy hybrid removed | X25519, FAIL | secp256r1, FAIL | secp384r1, FAIL | secp384r1, FAIL |

## What this does and does not show

- The `web-default` gate separated every original config (PASS) from its hybrid-removed copy (FAIL), on both
  gateways. That is 4 configs on one policy.
- The originals FAIL the other three policies because those policies name other groups
  (SecP256r1MLKEM768, MLKEM1024 and so on) that the demo configs never list. That is the policy doing what it
  says, not a defect in the configs, and it is not a statement about FIPS or CNSA compliance.
- `gate` evaluates the baseline handshakes only. The `hybrid-removal` mutation records inside a normal run are
  not what the gate reads, which is why the removed configs were run as inputs of their own.
- Two synthetic configs, one mutation, one host. It says nothing about other configs or gateway versions.
