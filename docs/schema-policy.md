# Schema policy

What a bundle's version numbers promise, and what the harness does with a bundle written by another
version. The rules in the first three sections are commitments for schema 1.x. The last section says what
the harness does today, measured, including where it falls short of them.

## What is versioned

| File | Field | Now |
|---|---|---|
| `manifest.json` | `schema_version` (string `MAJOR.MINOR`) | `1.6` |
| `coverage.json` | `coverage_schema_version` | `1.0` |
| `environment.json` | `environment_schema_version` | `1.0` |
| `policies.json` | `schema_version` (integer) | `1` |
| Client profile and policy definition files | `schema_version` (integer) | `1` |

The manifest version is the one that matters most. The history is in [result-schema.md](result-schema.md).

## Versioning

- **Minor bump (1.6 to 1.7): additive only.** New optional fields, new files in the bundle, new values in
  an existing enumeration. A reader written for 1.6 must ignore what it does not know. This includes
  unknown values in enumerations such as verdicts, so a consumer should treat an unknown value as
  "unknown", not as an error.
- **Major bump (1.x to 2.0): anything breaking.** The new major gets a new `schema_version`, a section in
  [result-schema.md](result-schema.md) and a CHANGELOG entry under **Breaking**.
- The harness version and the schema version are independent. A harness release may change nothing in the
  schema, or add a minor.

## What counts as breaking

Any of these needs a major bump:

- removing or renaming a field or a file;
- changing a field's type, its unit, or what it means;
- changing the meaning of an existing verdict, state or enumeration value (for example, making a
  verdict that meant "observed" mean "inferred");
- making an optional field required;
- tightening validation so that a bundle that was valid under the old schema is now rejected;
- changing the exit code or the shape of a machine-readable output that CI jobs read (`diagnose --json`,
  `diff`, `verify`, the `--fail-on` gate).

These are not breaking: new optional fields, new files, new enumeration values, wording changes in
human-readable text (`summary.md`, terminal output, `explanation` strings), and new `--fail-on` forms.
Do not parse prose.

Before 1.0 of the *harness*, its command-line output outside the schema may change in a minor release. It
did once: the `diagnose --json` shape changed in 0.2.0 and is under **Breaking** in the CHANGELOG. The
manifest schema is held to the rules above regardless.

## Deprecation

A field or value that is going to be removed is first marked **deprecated** in
[result-schema.md](result-schema.md) and the CHANGELOG, and keeps being written, with its meaning
unchanged, for at least two minor releases of the harness **and** at least six months after the release
that announced it, whichever is longer. Removal only happens in a major bump. A replacement is available
for the whole window.

Nothing is deprecated at the moment. One field has a documented preferred alternative:
`start.diagnosis.category` is a derived alias of `pattern_category` and should not be branched on.

## How old bundles stay loadable

- A harness reads every schema version its `manifest.schema.json` lists. Today that is `1.0`, `1.1`, `1.2`,
  `1.3`, `1.4`, `1.5` and `1.6`, and a test keeps the list, the documented table and the version the harness writes in step.
- A bundle is never rewritten in place. Fields an older bundle lacks are either recomputed when they can
  be (the coverage summary) or simply absent (a diagnosis in a 1.0 bundle), and the reports say which.
- `verify` warns, and does not fail, about files that a bundle's own version never wrote (a 1.0 bundle has
  no `coverage.json`).
- When a major bump removes support for an old major, the last harness release that reads it is named in
  the CHANGELOG, and a bundle can be read with that release.

## What the harness does today

Measured on 2026-12-10, see `docs/evidence/environment-and-unknown-schema.txt`. The `report` row was
re-measured on 2026-12-16 (UTC) by `tests/unit/test_results.py::test_report_refuses_an_unknown_schema`. The
saved verify transcript is from before schema `1.6`; the schema list in that file is historical.

| Situation | Behaviour |
|---|---|
| Bundle with a listed schema version (`1.0` to `1.6`) | Loads. Tests: `tests/unit/test_results.py::test_schema_1_0_bundle_without_diagnosis_still_loads_and_renders`, `tests/unit/test_verify.py::test_an_old_bundle_without_coverage_json_still_verifies_with_a_warning`, `tests/unit/test_coverage.py::test_older_manifests_without_the_fields_are_recomputed`. |
| `verify` on a bundle whose version is not listed (for example `9.9`) | Refuses: `manifest.json: does not match its schema: '9.9' is not one of ['1.0', '1.1', '1.2', '1.3', '1.4', '1.5', '1.6']`, exit code 1. |
| `report` on the same bundle | Refuses: schema is not one this harness reads, exit code 2. Test: `tests/unit/test_results.py::test_report_refuses_an_unknown_schema`. |
| Bundles older than 1.0 | None exist. |

Only schema 1.0 and 1.4 bundles are covered by an end-to-end load test. There are no frozen 1.1 or 1.2
bundles in the repository, so "1.1 and 1.2 bundles load" rests on the schema accepting them and on the
code paths that handle their missing fields, not on loading a real one.
