# Contributing

Thanks for helping. This project is a test harness: its value is that its verdicts are accurate and
its limits are stated. Changes that make a verdict sound more certain than the evidence are not welcome.

## Setup

```bash
make setup        # venv, editable install, builds the local TLS client image (network needed once)
make lint         # ruff check, ruff format --check, mypy
make test         # unit tests; integration tests run when Docker and the images are present
```

Integration tests need `nginx:1.29`, `haproxy:3.2` and the client image; they skip otherwise.

## Pull requests

- Keep them small and say what you measured. Link the command and output for behaviour claims.
- Add or update tests. Parser and mutation changes need a unit test that does not need Docker.
- Use Conventional Commits (`feat:`, `fix:`, `docs:`, `test:`, `chore:`).
- Do not add network calls, telemetry or new gateways without an issue and agreement first.
- No real hostnames, customer data, keys or certificates in configs, fixtures or logs.
- Contributed configs must be your own or have a clear licence, recorded in the manifest.
- If AI tools helped write a change, say so in the PR description.

## Adding things

Configs: [docs/writing-configs.md](docs/writing-configs.md). Mutations: [docs/mutations.md](docs/mutations.md).
Failure categories: add a rule and a hint in `docker/classify.py` and a case in `tests/unit/test_classify.py`.

Reports of configs that behave unexpectedly are welcome through the config-compatibility issue template.
Redact first (`pq-gateway-harness redact`) and read the result.
