# Evidence

Command output and measurements that `docs/claims.md` points at. Each file starts with the command and the
date it was captured. They are records of one run on one machine (macOS, arm64, Docker Desktop 28.3.3), not
guarantees; re-run the command to re-check.

| File | What it shows |
|---|---|
| `client-openssl-groups.txt` | OpenSSL version and TLS group list of the client image |
| `client-pinned-base-build.txt` | The client image rebuilt from the digest-pinned base: same OpenSSL, same groups |
| `behaviours.txt` | A missing image is an error, not a pull; a client in a `--network none` container's namespace has no route out |
| `coverage-synthetic.txt` | The mutation-coverage table the README quotes, from a fresh run |
| `python-versions.txt` | Unit tests on Python 3.11, 3.13 and 3.15 |
| `environment-and-unknown-schema.txt` | Docker version, and what `verify` and `report` do with an unknown schema version |
| `actionlint.txt`, `cosign-flags.txt`, `slsa-tooling-status.txt`, `release-build-dry-run.txt` | What was and was not checked about the release workflow (see `docs/releasing.md`) |
| `step4-gate/` | `pqgh gate` outputs and exit codes on the demo bundle and on hybrid-removed configs, four policies (see `docs/experiments/gate-check-demo-and-hybrid-removal.md`) |
| `scorecard-remote-pushed-bcc8b3f.*` | OpenSSF Scorecard v5.7.0 on the GitHub repository as pushed (before the hardening work): **4.1 / 10** |
| `scorecard-local-<commit>.*` | Scorecard v5.7.0 in local mode on a clean export of that commit: 9 checks only, **not comparable** with the remote score |
