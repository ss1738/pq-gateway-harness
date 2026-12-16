VENV ?= .venv
PY := $(VENV)/bin/python
BIN := $(VENV)/bin

.PHONY: setup test lint demo run-demo run-origin claims lock clean

setup:
	python3 -m venv $(VENV)
	$(PY) -m pip install -q --upgrade pip
	$(PY) -m pip install -q -e ".[dev]"
	$(BIN)/pq-gateway-harness init

test:
	$(BIN)/pytest -q

lint:
	$(BIN)/ruff check src tests
	$(BIN)/ruff format --check src tests
	$(BIN)/mypy src

# One command: pulls the digest-pinned images if missing, runs the demo, exits non-zero if a check fails.
demo:
	$(BIN)/pq-gateway-harness demo --pull

# Fails when the docs drift from the repository. Runs a fresh demo and compares it with the README.
claims:
	$(BIN)/pq-gateway-harness demo --pull > demo.out 2>&1 || (cat demo.out; exit 1)
	$(PY) tools/check_claims.py --demo-output demo.out; rc=$$?; rm -f demo.out; exit $$rc

# Regenerate the hashed lockfiles CI and the release workflow install from (needs uv).
lock:
	uv pip compile pyproject.toml --extra dev --generate-hashes --python-version 3.12 --universal -o requirements-dev.txt
	uv pip compile pyproject.toml --generate-hashes --python-version 3.12 --universal -o requirements.txt
	uv pip compile requirements-release.in --generate-hashes --python-version 3.12 --universal -o requirements-release.txt

# Broader run over every synthetic config (includes deliberately broken ones).
run-demo:
	$(BIN)/pq-gateway-harness run configs/synthetic \
	  --image nginx:1.29 --image haproxy:3.2 \
	  --mutation hybrid-removal --output results/

# Hybrid edge in front of a named origin; origin group comes from the origin log.
run-origin:
	$(BIN)/pq-gateway-harness run configs/origin \
	  --image nginx:1.29 --image haproxy:3.2 \
	  --output results/

clean:
	rm -rf $(VENV) build dist *.egg-info .pytest_cache .mypy_cache .ruff_cache
	find . -name __pycache__ -type d -prune -exec rm -rf {} +
