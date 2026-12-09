import json
from pathlib import Path
from typing import Any

from pq_gateway_harness.reporting.coverage import classify_cell, compute_coverage
from pq_gateway_harness.reporting.verify import verify_bundle

FIX = Path(__file__).parents[1] / "fixtures" / "manifest_example.json"


def bundle(tmp_path: Path, *, with_coverage: bool = True, record: bool = True) -> tuple[Path, dict[str, Any]]:
    manifest: dict[str, Any] = json.loads(FIX.read_text())
    if record:
        manifest["schema_version"] = "1.2"
        for r in manifest["results"]:
            for m in r["mutations"]:
                state, reason, _ = classify_cell(r, m)
                m.update(coverage_state=state, coverage_reason=reason)
    for r in manifest["results"]:  # the files the manifest points at
        for m in r["mutations"]:
            if m.get("diff_path"):
                (tmp_path / m["diff_path"]).parent.mkdir(parents=True, exist_ok=True)
                (tmp_path / m["diff_path"]).write_text("--- diff\n")
    (tmp_path / "manifest.json").write_text(json.dumps(manifest))
    if with_coverage:
        (tmp_path / "coverage.json").write_text(json.dumps(compute_coverage(manifest)))
    return tmp_path, manifest


def test_a_consistent_bundle_verifies(tmp_path: Path) -> None:
    run, _ = bundle(tmp_path)
    report = verify_bundle(run)
    assert report.ok, report.errors
    assert any("cells agree" in p for p in report.passed) and any("schema 1.2" in p for p in report.passed)


def test_an_old_bundle_without_coverage_json_still_verifies_with_a_warning(tmp_path: Path) -> None:
    run, _ = bundle(tmp_path, with_coverage=False, record=False)
    report = verify_bundle(run)
    assert report.ok and any("coverage.json: absent" in w for w in report.warnings)


def test_an_edited_coverage_json_is_caught(tmp_path: Path) -> None:
    run, _ = bundle(tmp_path)
    cov = json.loads((run / "coverage.json").read_text())
    cov["cells"][0]["state"] = "DETECTED" if cov["cells"][0]["state"] != "DETECTED" else "NOT_DETECTED"
    (run / "coverage.json").write_text(json.dumps(cov))
    report = verify_bundle(run)
    assert not report.ok and any("cells agree with the manifest" in e for e in report.errors)


def test_edited_totals_and_a_schema_violation_are_caught(tmp_path: Path) -> None:
    run, _ = bundle(tmp_path)
    cov = json.loads((run / "coverage.json").read_text())
    cov["totals"]["detected"] += 1
    (run / "coverage.json").write_text(json.dumps(cov))
    assert any("totals" in e for e in verify_bundle(run).errors)
    cov["label"] = "security score"
    (run / "coverage.json").write_text(json.dumps(cov))
    assert any("schema" in e for e in verify_bundle(run).errors)


def test_a_manifest_state_that_contradicts_its_own_observations_is_a_warning(tmp_path: Path) -> None:
    run, manifest = bundle(tmp_path)
    m = manifest["results"][0]["mutations"][0]
    m["coverage_state"] = "NOT_APPLICABLE"
    m["coverage_reason"] = "SHADOWED"
    (run / "manifest.json").write_text(json.dumps(manifest))
    (run / "coverage.json").write_text(json.dumps(compute_coverage(manifest)))
    report = verify_bundle(run)
    assert report.ok and any("differ from today's rules" in w for w in report.warnings)


def test_a_modified_saved_config_is_caught(tmp_path: Path) -> None:
    run, manifest = bundle(tmp_path)
    cfg = manifest["configs"][0]
    (run / "configs").mkdir()
    (run / "configs" / f"{cfg['id']}.conf").write_text("not the original\n")
    report = verify_bundle(run)
    assert any(f"config {cfg['id']} sha256" in e for e in report.errors)


def test_a_missing_manifest_is_an_error(tmp_path: Path) -> None:
    assert not verify_bundle(tmp_path).ok


def test_a_missing_referenced_file_is_an_error(tmp_path: Path) -> None:
    run, manifest = bundle(tmp_path)
    (run / manifest["results"][0]["mutations"][0]["diff_path"]).unlink()
    assert any("referenced diagnosis and diff files exist" in e for e in verify_bundle(run).errors)
