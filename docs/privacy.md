# Privacy

The core workflow sends nothing anywhere.

- **No telemetry, no accounts, no API keys.** The harness has no network client of its own.
- **Gateways have no network.** Each gateway container runs with `--network none`. The TLS clients join
  that container's network namespace, so they cannot reach anything else either. The integration
  test `test_gateways_never_get_a_network` asserts this against the recorded `docker` commands.
- **No implicit pulls.** A missing image is an error. `--pull` (and `init --pull`) are explicit.
- **The only network step** is `init`, which builds the TLS client image once from a Dockerfile printed
  in `src/pq_gateway_harness/docker/client_image.py` (it downloads Debian and the `openssl` package).
- **Your configs stay local.** They are copied into the results directory you choose
  (`configs/`, `mutations/`) and nowhere else.
- **Certificates are throwaway.** A self-signed pair is generated per run and mounted read-only. Do not
  put real private keys in test configs; the harness does not need them.

## What a results bundle contains

Config copies, mutated copies, gateway logs, raw TLS client transcripts and the manifest. Those can
contain host names (`server_name`, upstream names), internal paths and addresses. Treat a bundle as
sensitive until reviewed.

## Sharing a bundle

`pq-gateway-harness redact results/<run-id>` writes a `<run-id>-redacted` copy that removes config
text, masks IP addresses, common host-name patterns and home-directory paths in the logs and manifest,
and sets `run.redacted: true`. It is **best effort**: it works from patterns, not understanding. It
will miss unusual host names, comments in transcripts and anything it was not written to recognise.
Read the redacted copy before you share it.

## If telemetry is ever added

It will be opt-in, off by default, documented here first, and will never include configs, host names
or results. There is none today.
