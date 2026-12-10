# First run of the Action test on GitHub (2026-12-10)

Measured after one `git push origin main` (`bcc8b3f..e98c634`). Raw files are in this directory.

| Run | Event | Result | URL |
|---|---|---|---|
| CI | push | success (`lint-and-unit`, `integration`) | https://github.com/ss1738/pq-gateway-harness/actions/runs/48548705520 |
| Action test | push | success (job `action`) | https://github.com/ss1738/pq-gateway-harness/actions/runs/48548705693 |
| Action test | workflow_dispatch (`gh workflow run "Action test" --ref main`) | success (job `action`, 57 s) | https://github.com/ss1738/pq-gateway-harness/actions/runs/48549454655 |
| CodeQL | push | success | https://github.com/ss1738/pq-gateway-harness/actions/runs/48548705609 |

## What the upload step said (both Action test runs, identical)

- `Uploading results` then `Successfully uploaded results`, then `Analysis upload status is complete.`
  (`job-log-push.txt`, `job-log-dispatch.txt`; the step is the Action's `upload-sarif` with `category: pqgh-action-test`).
- Two warnings in each run, naming the two config files:
  `Calculated fingerprint of 1f4b2c304e3e0f3:1 for file configs/synthetic/nginx/nginx-hybrid-explicit.conf line 1, but found existing inconsistent fingerprint value 2cc5de1bcb9437bffd0a9c5b22a4e6a2:1`, and the same for
  `configs/synthetic/haproxy/haproxy-hybrid-explicit.cfg` (calculated `dae1cc51fc70457a:1`, found `0be6dae923b9fcfa13d9a527caa72161:1`).
  The upload was not rejected because of it.

## What GitHub recorded (`code-scanning-analyses.json`)

Two analyses for the tool `pq-gateway-harness`, category `pqgh-action-test`, ref `refs/heads/main`, commit `e98c634`:
ids 2365005067 (12:45:13Z, push run) and 2365036418 (12:49:29Z, manual run). Each has `results_count` 2,
`rules_count` 5, `error` empty, `warning` empty.

## Alerts (`code-scanning-alerts-all.json`, `alert-3.json`, `alert-4.json`)

| # | Rule | State | File and line | Tool |
|---|---|---|---|---|
| 3 | PQGH001 (PolicyMismatch), severity error | open | `configs/synthetic/nginx/nginx-hybrid-explicit.conf:1` | pq-gateway-harness |
| 4 | PQGH001 (PolicyMismatch), severity error | open | `configs/synthetic/haproxy/haproxy-hybrid-explicit.cfg:1` | pq-gateway-harness |
| 1 | py/incomplete-url-substring-sanitization, high | open | `tools/corpus_fetch.py:26` | CodeQL |
| 2 | py/incomplete-url-substring-sanitization, high | open | `tools/corpus_fetch.py:31` | CodeQL |

Alerts 3 and 4 were created at 12:45:13Z by the push run's upload. The 12:49:29Z upload from the manual run created
no new alerts: there are still two, `updated_at` is unchanged, and each alert has one instance on the first analysis key
`.github/workflows/action-test.yml:action`.

## Not checked

The Security tab in a browser was not opened; everything above is from the REST API and the job logs. Whether a later
upload that no longer contains a result closes its alert was not tested.
