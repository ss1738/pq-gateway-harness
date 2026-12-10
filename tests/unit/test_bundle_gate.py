from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any

import pytest

from pq_gateway_harness.cli.main import main
from pq_gateway_harness.policies.evaluate import evaluate_result
from pq_gateway_harness.reporting.policy_gate import FAIL, MISSING, PASS, run_gate
from tests.unit.test_policies import POLICIES, hs, manifest_with_policies, write_bundle

KNOWN = set(POLICIES)


def build(groups: list[str | None], **hs_over: Any) -> dict[str, Any]:
    """The 3-result fixture with browser-like negotiating groups[i] and web-default re-evaluated."""
    m = copy.deepcopy(manifest_with_policies())
    pols = [POLICIES["web-default"]]
    m["policies"]["definitions"] = [p.to_dict() for p in pols]
    for r, group in zip(m["results"], groups, strict=True):
        template = r["baseline"]["profiles"][0]
        r["baseline"]["profiles"] = [{**template, **hs("browser-like", group, **hs_over)}]
        r["policy"] = evaluate_result(pols, r, [])
    return m


def verdicts(result: Any) -> list[str]:
    return [x.verdict for x in result.lines]


def test_every_target_matching_passes_with_exit_0() -> None:
    result = run_gate(build(["X25519MLKEM768"] * 3), None, ["web-default"], KNOWN)
    assert verdicts(result) == [PASS, PASS, PASS] and result.code == 0


def test_a_mismatch_fails_with_exit_1_and_names_the_group_and_the_reason() -> None:
    result = run_gate(build(["X25519MLKEM768", "X25519", "X25519MLKEM768"]), None, ["web-default"], KNOWN)
    assert result.code == 1
    [bad] = [x for x in result.lines if x.verdict == FAIL]
    assert bad.observed_group == "X25519" and bad.profile == "browser-like"
    assert "X25519" in bad.reason and "not one of" in bad.reason


def test_an_unverified_clienthello_is_missing_evidence_never_a_pass() -> None:
    result = run_gate(build(["X25519MLKEM768"] * 3, verified=False), None, ["web-default"], KNOWN)
    assert set(verdicts(result)) == {MISSING} and result.code == 2
    assert "OFFER_NOT_VERIFIED" in result.lines[0].reason


def test_missing_evidence_outranks_a_failure_and_a_pass() -> None:
    m = build(["X25519MLKEM768", "X25519", "X25519MLKEM768"])
    m["results"][2]["baseline"]["profiles"][0]["offer_verified"] = False
    m["results"][2]["policy"] = evaluate_result([POLICIES["web-default"]], m["results"][2], [])
    result = run_gate(m, None, ["web-default"], KNOWN)
    assert sorted(set(verdicts(result))) == [FAIL, MISSING, PASS] and result.code == 2


def test_a_baseline_that_did_not_start_is_missing_evidence() -> None:
    m = build(["X25519MLKEM768"] * 3)
    m["results"][0]["baseline"]["start"]["started"] = False
    m["results"][0]["policy"] = evaluate_result([POLICIES["web-default"]], m["results"][0], [])
    result = run_gate(m, None, ["web-default"], KNOWN)
    assert result.code == 2 and result.lines[0].verdict == MISSING
    assert "BASELINE_NOT_STARTED" in result.lines[0].reason


def test_a_profile_that_was_not_run_is_missing_evidence() -> None:
    m = build(["X25519MLKEM768"] * 3)
    for r in m["results"]:
        r["baseline"]["profiles"] = []
        r["policy"] = evaluate_result([POLICIES["web-default"]], r, [])
    result = run_gate(m, None, ["web-default"], KNOWN)
    assert result.code == 2 and "PROFILE_NOT_RUN" in result.lines[0].reason


def test_a_policy_the_run_did_not_evaluate_is_missing_evidence() -> None:
    result = run_gate(build(["X25519MLKEM768"] * 3), None, ["cnsa-kex"], KNOWN)
    assert result.code == 2 and any("no evaluation of policy cnsa-kex" in n for n in result.notes)
    assert verdicts(result) == [MISSING]


def test_an_unknown_policy_exits_2_and_lists_the_known_ones() -> None:
    result = run_gate(build(["X25519MLKEM768"] * 3), None, ["nope"], KNOWN)
    assert result.code == 2 and result.lines == []
    assert "unknown policy nope" in result.notes[0] and "web-default" in result.notes[0]


def test_a_bundle_older_than_policy_evaluation_is_missing_evidence() -> None:
    m = build(["X25519MLKEM768"] * 3)
    m["schema_version"] = "1.2"
    m.pop("policies")
    for r in m["results"]:
        r.pop("policy")
    result = run_gate(m, None, ["web-default"], KNOWN)
    assert result.code == 2 and "predates policy evaluation" in result.notes[0]


def test_a_bundle_with_no_results_never_passes() -> None:
    m = build(["X25519MLKEM768"] * 3)
    m["results"] = []
    assert run_gate(m, None, ["web-default"], KNOWN).code == 2


def test_a_handshake_record_that_is_not_in_the_bundle_is_missing_evidence(tmp_path: Path) -> None:
    m = build(["X25519MLKEM768"] * 3)
    for r in m["results"]:
        r["baseline"]["profiles"][0]["handshake_record"] = "handshakes/x.json"
    assert run_gate(m, tmp_path, ["web-default"], KNOWN).code == 2
    (tmp_path / "handshakes").mkdir()
    (tmp_path / "handshakes" / "x.json").write_text("{}")
    assert run_gate(m, tmp_path, ["web-default"], KNOWN).code == 0


def test_the_lines_carry_the_digests_the_sarif_output_will_need() -> None:
    result = run_gate(build(["X25519MLKEM768"] * 3), None, ["web-default"], KNOWN)
    line = result.lines[0]
    assert line.config_sha256 and len(line.config_sha256) == 64
    assert line.image_digest is None or line.image_digest.startswith(("sha256:", "nginx@", "haproxy@"))


# ---- the command ----------------------------------------------------------------------------------------------


def test_the_command_exit_codes_and_one_line_per_target(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    bundle = write_bundle(tmp_path, build(["X25519MLKEM768", "X25519", "X25519MLKEM768"]))
    code = main(["gate", str(bundle), "--policy", "web-default"])
    out = capsys.readouterr().out
    assert code == 1
    rows = [ln for ln in out.splitlines() if ln.startswith(("PASS", "FAIL", "MISSING"))]
    assert len(rows) == 3 and "gate failed: a policy did not match (exit 1)" in out


def test_the_command_passes_with_exit_0(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    bundle = write_bundle(tmp_path, build(["X25519MLKEM768"] * 3))
    assert main(["gate", str(bundle), "--policy", "web-default"]) == 0
    assert "gate passed (exit 0)" in capsys.readouterr().out


def test_the_command_exits_2_for_an_unknown_policy(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    bundle = write_bundle(tmp_path, build(["X25519MLKEM768"] * 3))
    assert main(["gate", str(bundle), "--policy", "nope"]) == 2
    assert "unknown policy nope" in capsys.readouterr().out


@pytest.mark.parametrize("breakage", ["missing", "not-json", "schema"])
def test_the_command_exits_2_when_the_bundle_cannot_be_read_or_validated(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], breakage: str
) -> None:
    bundle = write_bundle(tmp_path, build(["X25519MLKEM768"] * 3))
    if breakage == "missing":
        (bundle / "manifest.json").unlink()
    elif breakage == "not-json":
        (bundle / "manifest.json").write_text("{nope")
    else:
        doc = json.loads((bundle / "manifest.json").read_text())
        del doc["results"]
        (bundle / "manifest.json").write_text(json.dumps(doc))
    assert main(["gate", str(bundle), "--policy", "web-default"]) == 2
    assert "evidence is missing or invalid (exit 2)" in capsys.readouterr().out


def test_an_older_schema_bundle_through_the_command_exits_2(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    m = json.loads((Path(__file__).parents[1] / "fixtures" / "manifest_example.json").read_text())
    assert m["schema_version"] in {"1.0", "1.1", "1.2", "1.3"}
    (tmp_path / "manifest.json").write_text(json.dumps(m))
    assert main(["gate", str(tmp_path), "--policy", "web-default"]) == 2
    out = capsys.readouterr().out
    assert "predates policy evaluation" in out or "no evaluation of policy web-default" in out
