# GitHub Action

> **Status (measured 2026-12-10).** The [action test workflow](../.github/workflows/action-test.yml) ran on GitHub
> twice (on push and by manual dispatch). Both runs succeeded, and both uploads ended "Successfully uploaded results"
> with processing complete. The alerts API then listed two open `PQGH001` alerts at line 1 of the two config files, and
> the second upload created no further alerts. GitHub also warned on both uploads that its own line fingerprints
> differ from our `primaryLocationLineHash`; that is expected and kept on purpose (see [policies.md](policies.md)). **Not checked:** the Security tab in a browser, and whether an alert closes
> when a later upload no longer contains it. Raw output and the exact numbers:
> [evidence/action-run/summary.md](evidence/action-run/summary.md).

The composite action in [`action.yml`](../action.yml) runs `pqgh gate` on a results bundle that an earlier step
produced. It does not start containers itself.

## Example

Copy this, replace `<full-commit-sha>` with a full 40-character commit of this repository (pin it, like every
action), and replace the `run` line with the command that produces your bundle.

```yaml
name: PQ gateway check
on: [pull_request]
permissions:
  contents: read
jobs:
  pq-gateway:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      security-events: write   # only needed with upload-sarif: "true"
    steps:
      - uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4.4.0
        with:
          persist-credentials: false
      # Produce the bundle: install the harness, then run it against your configs (needs Docker).
      - run: |
          python -m pip install "git+https://github.com/ss1738/pq-gateway-harness@<full-commit-sha>"
          pq-gateway-harness init
          pq-gateway-harness run ./configs --image nginx:1.29 --policy cnsa-kex --output out
          echo "BUNDLE=$(find out -mindepth 1 -maxdepth 1 -type d | sort | tail -1)" >> "$GITHUB_ENV"
      - uses: ss1738/pq-gateway-harness@<full-commit-sha>
        with:
          bundle: ${{ env.BUNDLE }}
          policy: cnsa-kex
          sarif-output: pqgh.sarif
          config-root: configs
          upload-sarif: "true"
```

## Inputs and outputs

| Input | Required | Meaning |
|---|---|---|
| `bundle` | yes | the `results/<run-id>` directory, relative to the workspace |
| `policy` | yes | one or more policy ids, separated by spaces |
| `sarif-output` | no | where to write SARIF; empty writes none |
| `upload-sarif` | no | `"true"` uploads `sarif-output` with `github/codeql-action/upload-sarif`; anything else uploads nothing. Default `"false"` |
| `config-root` | no | repo-relative directory holding the tested configs; gives each SARIF result its location |
| `location-uri` | no | repo-relative file for results that no config location covers |
| `category` | no | code scanning category, default `pq-gateway-harness` |

Outputs: `exit-code` (`0` pass, `1` policy mismatch, `2` evidence missing or invalid) and `sarif-written`.
The job fails unless the exit code is `0`; the SARIF is uploaded before that failure so the alerts exist.
If a SARIF cannot be given a repository location, no file is written, the exit code becomes `2`, and nothing is
uploaded: see [policies.md](policies.md#sarif-output).

Policies describe observed key-exchange parameters only. A passing job is not a statement about anything else.

## Runner requirement

Self-hosted runners need runner v2.327.1 or newer, because the pinned `actions/checkout` and `actions/setup-python` run on node24. This is derived from those actions' release notes and their `action.yml` runtime field (INFERRED for self-hosted runners; not run on one). GitHub-hosted runners were 2.338.2 in the 2026-12-10 runs.

## What was tested

MEASURED on a developer machine on 2026-12-10, by `tests/unit/test_action.py` and by running the script on real
bundles:

- `scripts/action-gate.sh` sets `exit-code` 0, 1 and 2 for a passing, a mismatching and an unverified bundle,
  writes SARIF only when asked, writes none and exits 2 when no location resolves, and refuses
  `upload-sarif: "true"` without a `sarif-output`.
- `action.yml` is composite, declares the inputs above, runs the upload step only when `upload-sarif` is
  `"true"` and a file was written, passes inputs to the shell only through the environment, and every
  third-party action in `action.yml` and the workflows is pinned by a full SHA with a version comment, apart
  from the SLSA generator in `release.yml`, which is referenced by tag and is documented in
  [releasing.md](releasing.md).
- The workflow files pass `actionlint`.

## What cannot be tested locally

- That GitHub accepts the upload, creates the alerts, anchors them to the config files, and does not duplicate
  them on the next run. This is the part the action test workflow exists to check.
- That the action's own steps run on a GitHub runner: `actions/setup-python`, the hashed install and the
  `upload-sarif` step were not executed here.
- `security-events: write` is not granted to pull requests from forks, so the upload cannot run there; the
  workflow skips forks.

## The action test workflow

[`.github/workflows/action-test.yml`](../.github/workflows/action-test.yml) builds the demo bundle and a
second bundle that judges the demo configs against `cnsa-kex` (they negotiate `X25519MLKEM768`, so the policy
does not match). It runs `./` on each. The second run is expected to fail and uploads two `PQGH001` alerts
under the category `pqgh-action-test`, located on `configs/synthetic/nginx/nginx-hybrid-explicit.conf` and
`configs/synthetic/haproxy/haproxy-hybrid-explicit.cfg`. The alerts are a deliberate test fixture: they say one
generated client negotiated a hybrid group, not that those configs are wrong. Dismiss them as "used in tests".
Uploads happen on pushes to `main` and manual runs only.

The action test has run on GitHub and succeeded. The alerts page on the Security tab has not been read, so
**display on the Security tab remains unverified** (C298).
