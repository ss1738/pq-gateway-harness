"""The policy gate: baseline comparison, diff, and --fail-on policy:<id>:<state>."""

import copy
from pathlib import Path
from typing import Any

import pytest

from pq_gateway_harness.cli.main import main
from pq_gateway_harness.policies.evaluate import evaluate_result
from pq_gateway_harness.policies.spec import load_policies
from pq_gateway_harness.reporting.diff import diff_runs, render_diff
from pq_gateway_harness.reporting.gate import (
    GateError,
    check_gates_can_fire,
    policy_changes,
    policy_hits,
    split_fail_on,
)
from pq_gateway_harness.reporting.regress import compare
from tests.unit.test_policies import hs, manifest_with_policies

POL = load_policies()


def judged(m: dict[str, Any], group: str, started: bool = True) -> dict[str, Any]:
    """A copy of the manifest whose first result's browser-like handshake negotiated `group`."""
    out = copy.deepcopy(m)
    r = out["results"][0]
    template = r["baseline"]["profiles"][0]
    r["baseline"]["profiles"] = [{**template, **hs("browser-like", group)}]
    r["baseline"]["start"]["started"] = started
    r["policy"] = evaluate_result([POL["web-default"]], r)
    return out


@pytest.fixture
def before() -> dict[str, Any]:
    return judged(manifest_with_policies(), "X25519MLKEM768")


# ---- baseline comparison ------------------------------------------------------------------


def test_matches_to_does_not_match_is_a_regression(before: dict[str, Any]) -> None:
    after = judged(before, "X25519")
    msgs = [f.message for f in compare(before, after).regressions]
    assert any(
        m.startswith("policy web-default: the observed handshake matched before and now does not")
        for m in msgs
    )


def test_does_not_match_to_matches_is_an_improvement(before: dict[str, Any]) -> None:
    worse = judged(before, "X25519")
    kinds = [(f.kind, f.message) for f in compare(worse, before).findings if "policy" in f.message]
    assert ("improvement", "policy web-default: now matches") in kinds


def test_losing_the_observation_is_not_called_a_policy_regression(before: dict[str, Any]) -> None:
    after = judged(before, "X25519MLKEM768", started=False)
    f = [x for x in compare(before, after).findings if "policy web-default" in x.message]
    assert f and all(x.kind == "info" for x in f)  # the start failure itself is reported elsewhere


def test_a_policy_dropped_from_the_run_is_info_not_a_regression(before: dict[str, Any]) -> None:
    after = copy.deepcopy(before)
    after["results"][0]["policy"]["evaluations"] = []
    f = [x for x in compare(before, after).findings if "policy web-default" in x.message]
    assert [x.kind for x in f] == ["info"] and "not in this run" in f[0].message


def test_a_changed_policy_definition_is_mentioned(before: dict[str, Any]) -> None:
    after = judged(before, "X25519")
    after["results"][0]["policy"]["evaluations"][0]["policy_version"] = 2
    msg = next(f.message for f in compare(before, after).regressions if "policy web-default" in f.message)
    assert "policy definition changed: v1 -> v2" in msg


def test_runs_without_policies_compare_as_before() -> None:
    m = manifest_with_policies()
    for r in m["results"]:
        r.pop("policy", None)
    assert not [f for f in compare(m, copy.deepcopy(m)).findings if "policy" in f.message]


# ---- diff ---------------------------------------------------------------------------------


def test_diff_flags_the_policy_regression_and_renders_it(before: dict[str, Any]) -> None:
    after = judged(before, "X25519")
    changes = diff_runs(before, after)
    flips = [c for c in changes if c["change"] == "policy web-default"]
    assert flips == [{**flips[0], "from": "MATCHES", "to": "DOES_NOT_MATCH", "policy_regression": True}]
    assert "policy web-default: MATCHES -> DOES_NOT_MATCH  [POLICY REGRESSION]" in render_diff(changes)


def test_diff_does_not_flag_an_improvement(before: dict[str, Any]) -> None:
    flips = [c for c in diff_runs(judged(before, "X25519"), before) if c["change"] == "policy web-default"]
    assert flips and not flips[0]["policy_regression"]


def write(tmp: Path, name: str, m: dict[str, Any]) -> str:
    import json

    d = tmp / name
    d.mkdir()
    (d / "manifest.json").write_text(json.dumps(m))
    return str(d)


def test_diff_exits_1_on_a_policy_regression_even_without_fail_on_change(
    before: dict[str, Any], tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    a, b = write(tmp_path, "a", before), write(tmp_path, "b", judged(before, "X25519"))
    assert main(["diff", a, b]) == 1
    assert "MATCHES to DOES_NOT_MATCH" in capsys.readouterr().err
    assert main(["diff", b, a]) == 0  # an improvement alone is exit 0 without --fail-on-change
    assert main(["diff", a, a]) == 0


def test_policy_changes_lists_only_what_changed(before: dict[str, Any]) -> None:
    r = before["results"][0]
    assert policy_changes(r, r) == []


# ---- --fail-on policy:<id>:<state> ---------------------------------------------------------


def test_split_fail_on_separates_verdicts_from_policy_gates() -> None:
    verdicts, gates = split_fail_on(
        ["MUTATION_NOT_DETECTED", "policy:cnsa-kex:does-not-match", "policy:web-default:MATCHES"]
    )
    assert verdicts == {"MUTATION_NOT_DETECTED"}
    assert gates == [("cnsa-kex", "DOES_NOT_MATCH"), ("web-default", "MATCHES")]


@pytest.mark.parametrize(
    "bad", ["policy:cnsa-kex", "policy::does-not-match", "policy:cnsa-kex:fails", "policy:a:b:c"]
)
def test_a_malformed_gate_is_an_error(bad: str) -> None:
    with pytest.raises(GateError):
        split_fail_on([bad])


def test_a_gate_on_a_policy_the_run_will_not_evaluate_is_an_error() -> None:
    gates = [("cnsa-kex", "DOES_NOT_MATCH")]
    check_gates_can_fire(gates, {"cnsa-kex", "web-default"}, {"cnsa-kex"})
    with pytest.raises(GateError, match="not evaluated in this run; add --policy cnsa-kex"):
        check_gates_can_fire(gates, {"cnsa-kex"}, set())
    with pytest.raises(GateError, match="no policy named 'nope'"):
        check_gates_can_fire([("nope", "MATCHES")], {"cnsa-kex"}, {"cnsa-kex"})


def test_policy_hits_name_the_config_and_policy(before: dict[str, Any]) -> None:
    after = judged(before, "X25519")
    first = after["results"][0]
    line = f"{first['config_id']} on {first['image_ref']}: web-default DOES_NOT_MATCH"
    assert line in policy_hits(after, [("web-default", "DOES_NOT_MATCH")])
    assert line not in policy_hits(before, [("web-default", "DOES_NOT_MATCH")])  # it matched before


def test_run_rejects_a_gate_on_an_unselected_policy_before_starting_anything(
    capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    (tmp_path / "c.conf").write_text("x")
    code = main(
        [
            "run",
            str(tmp_path),
            "--fail-on",
            "policy:cnsa-kex:does-not-match",
            "--config",
            str(tmp_path / "none"),
        ]
    )
    assert code == 2
    assert "add --policy cnsa-kex" in capsys.readouterr().err
    assert main(["run", str(tmp_path), "--fail-on", "policy:cnsa-kex:bogus"]) == 2


def test_diff_sees_a_policy_regression_in_a_config_that_was_edited_between_the_runs(
    before: dict[str, Any],
) -> None:
    after = judged(before, "X25519")
    cid = after["results"][0]["config_id"]
    next(c for c in after["configs"] if c["id"] == cid)["sha256"] = "f" * 64  # the edit changes the hash
    changes = diff_runs(before, after)
    assert any(
        c["change"].startswith("only in") for c in changes
    )  # the hash-keyed comparison cannot pair them
    flips = [c for c in changes if c["change"] == "policy web-default" and c.get("policy_regression")]
    assert len(flips) == 1 and "config edited between the runs" in flips[0]["subject"]
