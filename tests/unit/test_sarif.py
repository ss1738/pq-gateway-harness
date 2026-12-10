from __future__ import annotations

import copy
import hashlib
import json
from pathlib import Path
from typing import Any

import jsonschema
import pytest

from pq_gateway_harness.cli.main import main
from pq_gateway_harness.reporting.policy_gate import run_gate
from pq_gateway_harness.reporting.sarif import RULES, build_sarif
from tests.unit.test_bundle_gate import KNOWN, build
from tests.unit.test_policies import write_bundle

VENDORED = Path(__file__).parents[1] / "vendor" / "sarif-schema-2.1.0.json"
VENDORED_SHA256 = "c3b4bb2d6093897483348925aaa73af03b3e3f4bd4ca38cef26dcb4212a2682e"


def validate(doc: dict[str, Any]) -> None:
    schema = json.loads(VENDORED.read_text("utf-8"))
    jsonschema.Draft4Validator.check_schema(schema)
    jsonschema.Draft4Validator(schema).validate(doc)


def test_the_vendored_schema_is_the_unmodified_official_file() -> None:
    assert hashlib.sha256(VENDORED.read_bytes()).hexdigest() == VENDORED_SHA256
    note = (VENDORED.parent / "SARIF-SOURCE.md").read_text()
    assert "docs.oasis-open.org/sarif/sarif/v2.1.0" in note and "Fetched: 2026-12-10" in note


def test_the_validator_rejects_a_broken_log() -> None:
    log = build_sarif(
        build(["X25519"] * 3), None, run_gate(build(["X25519"] * 3), None, ["web-default"], KNOWN)
    )
    validate(log)
    broken = copy.deepcopy(log)
    del broken["runs"][0]["results"][0]["message"]
    with pytest.raises(jsonschema.ValidationError):
        validate(broken)
    broken = copy.deepcopy(log)
    broken["runs"][0]["results"][0]["level"] = "fatal"
    with pytest.raises(jsonschema.ValidationError):
        validate(broken)


def sarif_of(
    tmp: Path, groups: list[str | None], capsys: pytest.CaptureFixture[str], **hs_over: Any
) -> tuple[int, dict]:
    bundle = write_bundle(tmp, build(groups, **hs_over))
    out = tmp / "out.sarif"
    code = main(["gate", str(bundle), "--policy", "web-default", "--format", "sarif", "--output", str(out)])
    capsys.readouterr()
    return code, json.loads(out.read_text())


def test_a_passing_bundle_validates_and_has_no_results(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    code, log = sarif_of(tmp_path, ["X25519MLKEM768"] * 3, capsys)
    validate(log)
    run = log["runs"][0]
    assert code == 0 and run["results"] == [] and run["properties"]["gatePassed"] == 3
    assert run["invocations"] == [{"executionSuccessful": True, "exitCode": 0}]


def test_a_failing_bundle_validates_and_maps_to_error(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    code, log = sarif_of(tmp_path, ["X25519MLKEM768", "X25519", "X25519MLKEM768"], capsys)
    validate(log)
    [res] = log["runs"][0]["results"]
    assert code == 1 and res["ruleId"] == "PQGH001" and res["level"] == "error"
    p = res["properties"]
    assert p["observedGroup"] == "X25519" and p["policy"] == "web-default"
    assert len(p["configSha256"]) == 64 and p["profile"] == "browser-like"
    assert "locations" not in res  # the bundle has no config copy, so no location is invented


def test_a_missing_evidence_bundle_validates_and_maps_to_error(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    code, log = sarif_of(tmp_path, ["X25519MLKEM768"] * 3, capsys, verified=False)
    validate(log)
    results = log["runs"][0]["results"]
    assert code == 2 and {r["ruleId"] for r in results} == {"PQGH002"} and len(results) == 3
    assert "OFFER_NOT_VERIFIED" in results[0]["message"]["text"]
    assert log["runs"][0]["invocations"] == [{"executionSuccessful": False, "exitCode": 2}]


def test_the_rule_ids_are_stable_and_every_result_points_at_its_rule(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert [r["id"] for r in RULES] == ["PQGH001", "PQGH002", "PQGH101", "PQGH102"]
    _, log = sarif_of(tmp_path, ["X25519"] * 3, capsys)
    for res in log["runs"][0]["results"]:
        assert RULES[res["ruleIndex"]]["id"] == res["ruleId"]


def finding(state: str, line: int | None = 7) -> dict[str, Any]:
    return {
        "id": "DEFAULT_KEYWORD_IN_GROUP_LIST", "cve": "CVE-2026-2673", "state": state, "confidence": "LOW",
        "reason": "r", "library": {"name": "OpenSSL", "version": "3.5.5"},
        "configured": [{"line": line, "text": "ssl_ecdh_curve DEFAULT;"}] if line else [],
        "observed_with_profile": "hybrid-deferred" if state != "POSSIBLE" else None,
    }  # fmt: skip


def with_findings(tmp: Path, states: list[str], lines: list[int | None]) -> Path:
    m = build(["X25519MLKEM768"] * 3)
    for r, s, ln in zip(m["results"], states, lines, strict=False):
        r["config_findings"] = [finding(s, ln)]
    bundle = write_bundle(tmp, m)
    (bundle / "configs").mkdir()
    for c in m["configs"]:
        (bundle / "configs" / f"{c['id']}{Path(c['path']).suffix}").write_text("ssl_ecdh_curve DEFAULT;\n")
    return bundle


def test_findings_map_possible_to_note_and_observed_to_warning_and_validate(tmp_path: Path) -> None:
    bundle = with_findings(tmp_path, ["POSSIBLE", "OBSERVED", "NOT_EXHIBITED"], [7, 7, 7])
    out = tmp_path / "f.sarif"
    assert main(["report", str(bundle), "--format", "sarif", "--output", str(out)]) == 0
    log = json.loads(out.read_text())
    validate(log)
    run = log["runs"][0]
    by_rule = {r["ruleId"]: r for r in run["results"]}
    assert set(by_rule) == {"PQGH101", "PQGH102"}
    assert by_rule["PQGH101"]["level"] == "note" and by_rule["PQGH102"]["level"] == "warning"
    assert run["properties"]["findingsNotExhibited"] == 1
    p = by_rule["PQGH102"]["properties"]
    assert p["cve"] == "CVE-2026-2673" and p["observedWithProfile"] == "hybrid-deferred"
    assert len(p["configSha256"]) == 64 and p["imageRef"]


def test_the_region_is_present_only_when_the_config_line_is_known(tmp_path: Path) -> None:
    bundle = with_findings(tmp_path, ["POSSIBLE", "OBSERVED"], [7, None])
    log = build_sarif(json.loads((bundle / "manifest.json").read_text()), bundle)
    validate(log)
    known, unknown = log["runs"][0]["results"]
    assert known["locations"][0]["physicalLocation"]["region"] == {"startLine": 7}
    assert known["locations"][0]["physicalLocation"]["artifactLocation"]["uri"].startswith("configs/")
    assert "region" not in unknown["locations"][0]["physicalLocation"]


def test_no_location_is_invented_when_the_config_copy_is_not_in_the_bundle(tmp_path: Path) -> None:
    bundle = with_findings(tmp_path, ["POSSIBLE"], [7])
    for f in (bundle / "configs").iterdir():
        f.unlink()
    log = build_sarif(json.loads((bundle / "manifest.json").read_text()), bundle)
    validate(log)
    assert "locations" not in log["runs"][0]["results"][0]


def test_gate_sarif_carries_findings_too_and_exit_code_is_unchanged(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    bundle = with_findings(tmp_path, ["OBSERVED"], [7])
    code = main(["gate", str(bundle), "--policy", "web-default", "--format", "sarif"])
    cap = capsys.readouterr()
    log = json.loads(cap.out)
    validate(log)
    assert code == 0 and [r["ruleId"] for r in log["runs"][0]["results"]] == ["PQGH102"]
    assert "gate exit 0" in cap.err
