# Startup-failure diagnostics

## What this adds on top of the existing classifier

`docker/classify.py` keeps its lower-case categories (`missing_errorfile`, `unknown_directive`, ...,
and `unclassified` as the honest fallback); they are reported as `pattern_category`. On top of them:

1. an **owner** (`CONFIG`, `PACKAGING_DIVERGENCE`, `ENVIRONMENT`, `TLS_LIBRARY`, `UNKNOWN`), decided by
   comparing the tested image with the official image of the same gateway version;
2. a **confidence** (`HIGH`, `MEDIUM`, `LOW`) that follows from what was verified;
3. **location and evidence**: config file and line, directive, subject path, exact stderr lines, the
   saved stderr path and the measurements used;
4. a **suggested action** per category and owner;
5. bundle **provenance** (`environment.json`).


When a config does not start, the harness writes a **diagnosis**: what failed, whose problem it is,
how sure the harness is, and the evidence. It is stored in three places: `diagnostics/<key>.json`,
`start.diagnosis` in `manifest.json` (for the baseline and for each mutated run), and the
"Startup failures" section of `summary.md` and the terminal output.

```text
haproxy-07  START_FAILED  unknown_directive  owner=CONFIG  HIGH
  haproxy.cfg:3  ssl-default-server-curves
  Error: [ALERT]    (1) : config : parsing [/usr/local/etc/haproxy/haproxy.cfg:3] : unknown keyword 'ssl-default-server-curves' in 'global' section; did you mean 'ssl-default-server-ciphers' maybe ?
  Measured: keyword ssl-default-server-curves: accepted on 3.0.32, 3.2.28; rejected on 2.8.33
  Official image: yes: the official image of this version rejects it too
  Why: haproxy 2.8.33-21143c5 does not recognise the directive 'ssl-default-server-curves'. It was measured as accepted on 3.0.32, 3.2.28. It was measured as rejected on 2.8.33. The related directive 'ssl-default-bind-cu
  Next: Use an image from a version that accepts 'ssl-default-server-curves' (3.0.32, 3.2.28), or replace it with an alternative supported on this version after verifying its behaviour.
  Evidence: logs/haproxy-07.haproxy_2.8.baseline.check.log  (diagnostics/haproxy-07.haproxy_2.8.baseline.json)
```

(Real output: HAProxy 2.8.33 on a config using `ssl-default-server-curves`.)

Every failed config gets a diagnosis. If nothing matches, it is `UNKNOWN_STARTUP_FAILURE` with `LOW`
confidence and the gateway's last output; the harness never forces a category.

## Two levels: category and owner

`category` says **what** failed (`pattern_category` is the lower-case classifier name). `owner` says **whose** problem it is. The same category can
have different owners, so they are separate fields.

| Owner | Meaning | Example |
|---|---|---|
| `CONFIG` | The config is invalid, references a file the user did not provide, or uses a directive this version rejects. | `include /etc/nginx/pqgh-extra/missing.conf;` that nobody supplied. |
| `PACKAGING_DIVERGENCE` | The image under test lacks something the **official image ships**. Never reported merely because a path is absent in the official image. | A custom HAProxy image without `/usr/local/etc/haproxy/errors/`. |
| `ENVIRONMENT` | The official image behaves the same way; the runtime lacks a resource or permission. | `/run/haproxy` does not exist; a UNIX socket cannot be bound. A Debian-style path (`/etc/haproxy/errors/...`) that the official image does not have either. |
| `TLS_LIBRARY` | The TLS library the image links cannot do what the config asks. | nginx 1.25 (OpenSSL 3.0) rejecting `X25519MLKEM768`. |
| `ENVIRONMENT` | (category `TEST_ENVIRONMENT_ERROR`) The harness could not run the test. | Docker not running. |
| `UNKNOWN` | Not established. | Unmatched output. |

An unrecognised group name (a misspelling) is owned by `CONFIG`, not `TLS_LIBRARY`, even on an
image that also lacks ML-KEM.

## Categories

`CONFIG_ERROR`, `MISSING_FILE`, `MISSING_CERTIFICATE_OR_KEY`, `MISSING_DHPARAM`,
`MISSING_LUA_FILE_OR_MODULE`, `MISSING_ERRORFILE`, `UNKNOWN_DIRECTIVE`, `UNSUPPORTED_MODULE`,
`MISSING_RUNTIME_DIRECTORY`, `UNIX_SOCKET_PERMISSION`, `PORT_BIND_FAILURE`,
`INVALID_TEMPLATE_OR_UNRENDERED_VARIABLE`, `TLS_LIBRARY_CAPABILITY_LIMITATION`,
`IMAGE_PACKAGING_DIVERGENCE`, `TEST_ENVIRONMENT_ERROR`, `UNKNOWN_STARTUP_FAILURE`.

`PACKAGING_DIVERGENCE` appears as an `owner` on a file-type category (for example
`MISSING_ERRORFILE` with owner `PACKAGING_DIVERGENCE`), and **only** when the official image was
measured to have the path and the tested image measured not to. If the official image cannot be
checked, a missing path in a custom image is `owner=UNKNOWN`, `LOW`, and says so. `UNKNOWN_STARTUP_FAILURE` is
always `LOW`.

## Confidence

| Level | Rule |
|---|---|
| `HIGH` | The gateway's exact error text **and** at least one independently verified condition (for example `test -e` run in the target image, a direct comparison with the official image, the gateway version read from the image). |
| `MEDIUM` | A strong pattern in the gateway's error text, but nothing was independently verified, or the official-image comparison rests on a recorded measurement rather than a live check. |
| `LOW` | Plausible only. The cause is not established. |

`confidence_reason` says which rule applied, and `verified` lists each condition that was checked.

**A LOW diagnosis never changes a verdict.** It is shown with a note, and the run's verdict details
record `uncertainty`. For example, `IMAGE_CAPABILITY_MISSING` is added only when the diagnosis is not
LOW and the capability probe agrees.

### Reading a LOW diagnosis

Treat it as a lead. Open the file named in `evidence[0].path`, read the `error_lines` (they carry log
line numbers), and decide for yourself. LOW also appears when observations contradict the usual
explanation, for example the gateway reports a file missing but it exists in the image (a permission
or path-at-runtime problem), or a probe shows the image *can* negotiate a group it rejected.

## How a diagnosis is generated

1. `docker/classify.py` matches the gateway's own error text with regular expressions and gives a
   pattern-layer category (kept as `legacy_category`).
2. `diagnostics/extract.py` pulls out the error lines (nginx prints each twice; duplicates collapse),
   the subject (path, directive, group) and the config location. The line is taken from the gateway's
   own message when it gives one. nginx does not for certificates, so the config is searched for the
   subject and the line is accepted **only if exactly one line matches** (`location.source` is
   `gateway_error` or `config_search`).
3. `diagnostics/engine.py` verifies conditions by running commands in the target image
   (`diagnostics/probe.py`: `test -e`, `getent`) and compares with the official image. It probes the
   official reference image live if it is present locally; otherwise it uses recorded measurements.
4. Responsibility and confidence follow from what was verified.

Each probe is stored in `evidence` with the exact command and exit code.

## The official-image knowledge layer

`src/pq_gateway_harness/knowledge/official_images.json` holds facts measured on the Docker Official
Images (path presence, whether a keyword is accepted), with image digests and the measurement time.
Regenerate it with:

```bash
# the same measurement code as `pq-gateway-harness diagnose`; run with the harness's Python
.venv/bin/python tools/record_official_image_facts.py nginx:1.25 nginx:1.27 nginx:1.29 haproxy:2.8 haproxy:3.0 haproxy:3.2 \
  > src/pq_gateway_harness/knowledge/official_images.json
```

`pq-gateway-harness diagnose --image <ref>` writes the same format (adding the capability probe), so
its output for an official image is a valid input for this file. Both use
`src/pq_gateway_harness/knowledge/measure.py`.

Verified there (2026-12-09; re-recorded with the merged code, identical facts): HAProxy 2.8.33, 3.0.32 and 3.2.28 all have `/usr/local/etc/haproxy/errors/`
and lack `/etc/haproxy/errors/`, `/run/haproxy` and `/var/run/haproxy`. `ssl-default-server-curves`
is rejected by 2.8.33 and accepted by 3.0.32 and 3.2.28; `ssl-default-bind-curves` is accepted by all
three. So a diagnosis says "this keyword is rejected on this version", never that 2.8 lacks all curve
directives. nginx 1.25 and 1.27 link OpenSSL 3.0 (no ML-KEM); 1.29 links OpenSSL 3.5.

Image identity is by **digest**. An image is treated as official only if its repo digest or image id
is one recorded in `official_images.json` (`image.official_status = "official"`). If the *name* is an
official one (`nginx`, `haproxy`, `docker.io/library/...`) but the digest is not recorded
(`name_matches_digest_differs`), the diagnosis says so, the image is not used as an official baseline,
and it is compared against the official reference like a custom image. A local reference tag
(`haproxy:3.2`) is only probed live if its digest matches the recorded one; if the tag has moved, the
recorded measurement is used instead (MEDIUM confidence) and the evidence says why.

Consequence: when a tag such as `nginx:1.29` moves to a newer patch release, diagnoses on it lose
HIGH confidence until the facts are re-recorded. CI pulls the digests in `images.lock.json` for this
reason.

## Adding a known pattern

1. Capture the real failing output into `tests/fixtures/gateway_logs/` (run the gateway and copy the
   saved `logs/<key>.check.log` or `.gateway.log`).
2. Add a rule to `RULES` in `docker/classify.py` (and a hint in `HINTS`).
3. If the category needs special handling, add a case in `diagnostics/engine.py:diagnose_failure`.
   Decide what can be **verified** (a command in the image, a recorded fact) and let confidence
   follow from that.
4. Add a test in `tests/unit/test_diagnostics.py` using the captured log. Every captured log is also
   run through a generic test that checks the diagnosis is complete.
5. If it depends on an official-image fact, add the path or keyword to
   `tools/record_official_image_facts.py` and regenerate the knowledge file.

## Limits

- Pattern matching is on English error text of the versions measured. A different version may word
  an error differently; it will fall back to `UNKNOWN_STARTUP_FAILURE` rather than a wrong category.
- Only the first matching cause is diagnosed. A config with two problems is diagnosed for the first
  one the gateway reports.
- Recorded official-image facts are for the versions listed above.
