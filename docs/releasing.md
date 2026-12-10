# Releasing

How a release is cut and how anyone can check it. The workflow is `.github/workflows/release.yml`. It has
**not been run on GitHub**: no tag has been pushed since it was written. See
[What was and was not tested](#what-was-and-was-not-tested).

## What a release contains

| File | What it is |
|---|---|
| `pq_gateway_harness-X.Y.Z-py3-none-any.whl` and `pq_gateway_harness-X.Y.Z.tar.gz` | The wheel and the sdist, built by `python -m build`. |
| `sbom.cdx.json` | CycloneDX 1.6 SBOM of the wheel plus the runtime dependencies it installs, taken from the hashed lockfile `requirements.txt`. |
| `*.sigstore.json` | One Sigstore bundle per file above (signature, short-lived certificate, transparency-log entry). Keyless: no key is stored anywhere. The identity is the release workflow at the release tag. |
| `pq-gateway-harness.intoto.jsonl` | SLSA build provenance from the `slsa-github-generator` generic workflow, naming the SHA-256 of every file above. |

The last job creates a **draft** release. Nothing is published until a person publishes it.

## Cutting a release

Each step needs the maintainer; the workflow does not do them.

1. Change the version in `pyproject.toml` and finish `CHANGELOG.md`.
2. `make test lint demo claims` all pass on that commit, and CI is green on `main`.
3. Tag the commit and push the tag. The tag must be `v` plus the exact version in `pyproject.toml`, or the
   first workflow step stops the run:
   ```bash
   git tag -a vX.Y.Z -m "short message"
   git push origin vX.Y.Z
   ```
4. Watch the **Release** run. Four jobs: `build`, `sign`, `provenance`, `release`.
5. Open the draft release, download the files and run the checks below. Publish only when they pass.

`v0.2.0` was tagged before this workflow existed, so it has no signatures or provenance. Do not move that
tag. The first release made by this workflow is the next one.

## Verifying a release

Download every file from the release into one directory, then:

```bash
V=X.Y.Z   # the version, without the v

# 1. Sigstore signatures (needs cosign v3). The identity is the release workflow at that tag.
for f in pq_gateway_harness-$V-py3-none-any.whl pq_gateway_harness-$V.tar.gz sbom.cdx.json; do
  cosign verify-blob \
    --bundle "$f.sigstore.json" \
    --certificate-identity "https://github.com/ss1738/pq-gateway-harness/.github/workflows/release.yml@refs/tags/v$V" \
    --certificate-oidc-issuer https://token.actions.githubusercontent.com \
    "$f"
done

# 2. SLSA provenance (needs slsa-verifier, see below).
slsa-verifier verify-artifact \
  pq_gateway_harness-$V-py3-none-any.whl pq_gateway_harness-$V.tar.gz sbom.cdx.json \
  --provenance-path pq-gateway-harness.intoto.jsonl \
  --source-uri github.com/ss1738/pq-gateway-harness \
  --source-tag "v$V"
```

A bundle that fails to verify, a file that was changed after signing, or a different workflow or tag in the
certificate all make `cosign verify-blob` exit non-zero. Treat any non-zero exit as "do not install".

`slsa-verifier` releases are at <https://github.com/slsa-framework/slsa-verifier/releases>; check the
download against the `SHA256SUM.md` in that repository before running it.

## The SLSA tooling is archived

Measured on 2026-12-10 with `gh api repos/<repo> --jq .archived`: `slsa-framework/slsa-github-generator` and
`slsa-framework/slsa-verifier` are both **archived** (last pushed 2026-12-02). Their READMEs recommend
[GitHub artifact attestations](https://docs.github.com/en/actions/concepts/security/artifact-attestations),
verified with `gh attestation verify` or `slsa-framework/verifier`.

This project uses the generator and verifier because that was the specified design. The consequences are
real: they get no security fixes, and Dependabot will not move them. The generator also cannot be pinned by
commit hash (its README says the build fails if it is), so `release.yml` references it by the tag `v2.1.0`,
the one exception to the SHA-pinning rule. `tests/unit/test_workflows.py` allows exactly that reference and
nothing else. Switching to `actions/attest-build-provenance` would remove the exception and the archived
dependency; it is a decision for the maintainer.

## What was and was not tested

| Part | Status |
|---|---|
| Workflow syntax and expressions | **Tested.** `actionlint` 1.7.12 reports no findings on both workflows. |
| Tag equals `pyproject.toml` version check | **Tested** in a `python:3.12-bookworm` container: matches `v0.2.0`, refuses `v9.9.9`. |
| Hashed install of the build tools, `python -m build`, runtime-lockfile install, CycloneDX SBOM, `sha256sum` plus `base64 -w0` | **Tested** in that container (Linux, Python 3.12); the SBOM lists the 7 runtime dependencies from the lockfile. |
| Release-tool and cosign flags | **Partly tested.** `cosign` v3.1.5 `--help` shows `--bundle`, `--certificate-identity` and `--certificate-oidc-issuer` on `verify-blob`, and `--bundle` and `--yes` on `sign-blob`. `slsa-verifier verify-artifact` flags were read from its v2.7.1 README. |
| Keyless signing in GitHub Actions | **Not tested.** It needs a real OIDC token from a GitHub run. The `cosign sign-blob` and `cosign verify-blob` commands above have never been run against a real bundle. |
| SLSA provenance generation and `slsa-verifier verify-artifact` | **Not tested.** The generator runs only on GitHub. The input and output names come from its README, not from a run. |
| `gh release create --draft --verify-tag` | **Not tested.** |
| Artifact up/download between jobs (`upload-artifact` v7, `download-artifact` v8) | **Not tested.** Their behaviour with the names used here is unconfirmed. |
| Dependabot updating `requirements*.txt` while keeping hashes | **Not tested.** It may open pull requests that do not carry hashes; `make lock` regenerates them. |

Expect to fix things on the first real run. Do it on a throwaway tag in a fork before the first real tag.
