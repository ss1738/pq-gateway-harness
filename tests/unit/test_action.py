"""The composite action's gate script, run for real against `pqgh`, plus structural checks on action.yml."""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
import yaml

from tests.unit.test_bundle_gate import build
from tests.unit.test_policies import write_bundle
from tests.unit.test_sarif import put_configs

ROOT = Path(__file__).parents[2]
SCRIPT = ROOT / "scripts" / "action-gate.sh"
BIN = Path(sys.executable).parent


def run_script(cwd: Path, **env: str) -> tuple[subprocess.CompletedProcess[str], dict[str, str]]:
    github_output = cwd / "github_output"
    github_output.write_text("")
    full = {
        "PATH": f"{BIN}{os.pathsep}{os.environ['PATH']}",
        "GITHUB_OUTPUT": str(github_output),
        "HOME": str(cwd),
    }
    proc = subprocess.run(
        ["bash", str(SCRIPT)], cwd=cwd, env={**full, **env}, capture_output=True, text=True, check=False
    )
    outputs = dict(line.split("=", 1) for line in github_output.read_text().splitlines() if "=" in line)
    return proc, outputs


def make_bundle(cwd: Path, groups: list[str | None], **hs: Any) -> str:
    m = build(groups, **hs)
    put_configs(cwd, m)
    (cwd / "run").mkdir()
    write_bundle(cwd / "run", m)
    return "run"


def test_a_passing_bundle_sets_exit_code_0_and_writes_sarif_only_when_asked(tmp_path: Path) -> None:
    bundle = make_bundle(tmp_path, ["X25519MLKEM768"] * 3)
    proc, out = run_script(tmp_path, PQGH_BUNDLE=bundle, PQGH_POLICY="web-default")
    assert proc.returncode == 0 and out == {"exit-code": "0", "sarif-written": "false"}
    assert not (tmp_path / "gate.sarif").exists()
    proc, out = run_script(
        tmp_path, PQGH_BUNDLE=bundle, PQGH_POLICY="web-default", PQGH_SARIF_OUTPUT="gate.sarif"
    )
    assert out == {"exit-code": "0", "sarif-written": "true"}
    assert json.loads((tmp_path / "gate.sarif").read_text())["runs"][0]["results"] == []


def test_a_policy_mismatch_sets_exit_code_1_and_the_sarif_holds_the_result(tmp_path: Path) -> None:
    bundle = make_bundle(tmp_path, ["X25519", "X25519MLKEM768", "X25519MLKEM768"])
    proc, out = run_script(
        tmp_path,
        PQGH_BUNDLE=bundle,
        PQGH_POLICY="web-default",
        PQGH_SARIF_OUTPUT="out/gate.sarif",
        PQGH_CONFIG_ROOT="configs",
    )
    assert out == {"exit-code": "1", "sarif-written": "true"}
    results = json.loads((tmp_path / "out" / "gate.sarif").read_text())["runs"][0]["results"]
    assert [r["ruleId"] for r in results] == ["PQGH001"]
    assert results[0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"].startswith("configs/")


def test_missing_evidence_sets_exit_code_2(tmp_path: Path) -> None:
    bundle = make_bundle(tmp_path, ["X25519MLKEM768"] * 3, verified=False)
    _, out = run_script(tmp_path, PQGH_BUNDLE=bundle, PQGH_POLICY="web-default")
    assert out["exit-code"] == "2"


def test_a_sarif_that_cannot_be_located_turns_a_failing_gate_into_exit_2_and_writes_nothing(
    tmp_path: Path,
) -> None:
    bundle = make_bundle(tmp_path, ["X25519", "X25519MLKEM768", "X25519MLKEM768"])
    proc, out = run_script(
        tmp_path, PQGH_BUNDLE=bundle, PQGH_POLICY="web-default", PQGH_SARIF_OUTPUT="gate.sarif"
    )
    assert out == {"exit-code": "2", "sarif-written": "false"}
    assert not (tmp_path / "gate.sarif").exists()
    assert "::error::no SARIF was written" in proc.stdout


def test_upload_without_a_sarif_path_is_refused_before_anything_runs(tmp_path: Path) -> None:
    bundle = make_bundle(tmp_path, ["X25519MLKEM768"] * 3)
    proc, out = run_script(tmp_path, PQGH_BUNDLE=bundle, PQGH_POLICY="web-default", PQGH_UPLOAD_SARIF="true")
    assert out == {"exit-code": "2", "sarif-written": "false"}
    assert "upload-sarif is true but sarif-output is empty" in proc.stdout


def test_several_policies_separated_by_spaces_are_all_judged(tmp_path: Path) -> None:
    bundle = make_bundle(tmp_path, ["X25519MLKEM768"] * 3)
    proc, out = run_script(tmp_path, PQGH_BUNDLE=bundle, PQGH_POLICY="web-default cnsa-kex")
    assert out["exit-code"] == "2" and "policy=cnsa-kex" in proc.stdout  # cnsa-kex was never evaluated


# ---- action.yml ----------------------------------------------------------------------------------------------


@pytest.fixture(scope="module")
def action() -> dict[str, Any]:
    doc: dict[str, Any] = yaml.safe_load((ROOT / "action.yml").read_text())
    return doc


def test_the_action_declares_the_three_requested_inputs_and_is_composite(action: dict[str, Any]) -> None:
    assert action["runs"]["using"] == "composite"
    assert {"policy", "bundle", "sarif-output"} <= set(action["inputs"])
    assert action["inputs"]["upload-sarif"]["default"] == "false"
    assert action["inputs"]["policy"]["required"] and action["inputs"]["bundle"]["required"]


def test_the_upload_step_runs_only_if_an_input_enables_it(action: dict[str, Any]) -> None:
    [upload] = [s for s in action["runs"]["steps"] if "upload-sarif" in s.get("uses", "")]
    assert "inputs.upload-sarif == 'true'" in upload["if"]
    assert "steps.gate.outputs.sarif-written == 'true'" in upload["if"]


def test_every_third_party_action_is_pinned_by_full_sha_with_a_version_comment() -> None:
    text = (ROOT / "action.yml").read_text() + "".join(
        p.read_text() for p in (ROOT / ".github" / "workflows").glob("*.yml")
    )
    uses = re.findall(r"^\s*(?:-\s*)?uses:\s*(\S+)(.*)$", text, flags=re.M)
    assert uses
    for ref, rest in uses:
        if ref.startswith("./"):
            continue
        if ref.startswith("slsa-framework/slsa-github-generator/") and ref.endswith("@v2.1.0"):
            continue  # release.yml, unchanged by this work: referenced by tag, not pinned by SHA
        assert re.fullmatch(r"[\w./-]+@[0-9a-f]{40}", ref), ref
        assert re.search(r"#\s*v\d", rest), f"{ref} has no version comment"


def test_inputs_reach_the_shell_only_through_the_environment(action: dict[str, Any]) -> None:
    for step in action["runs"]["steps"]:
        assert "${{ inputs." not in step.get("run", ""), step["name"]
