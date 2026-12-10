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
from pq_gateway_harness.reporting.sarif import RULES, SarifLocationError, build_sarif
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


def test_the_validator_rejects_a_broken_log(repo: Path) -> None:
    m = build(["X25519"] * 3)
    log = build_sarif(
        m, None, run_gate(m, None, ["web-default"], KNOWN), repo_root=repo, location_uri=_repo_file(repo)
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


def _repo_file(root: Path, name: str = "gateway.conf") -> str:
    (root / name).write_text("ssl_ecdh_curve DEFAULT;\n")
    return name


@pytest.fixture
def repo(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """A fake repository root: the working directory, holding configs/ and results/."""
    monkeypatch.chdir(tmp_path)
    (tmp_path / "configs").mkdir()
    return tmp_path


def put_configs(root: Path, m: dict[str, Any], content: str = "ssl_ecdh_curve DEFAULT;\n") -> None:
    """Write each manifest config under configs/ and make the manifest hash match the file."""
    (root / "configs").mkdir(exist_ok=True)
    for c in m["configs"]:
        path = root / "configs" / Path(c["path"]).name
        path.write_text(content)
        c["sha256"] = hashlib.sha256(content.encode()).hexdigest()


def bundle_of(root: Path, m: dict[str, Any], name: str = "results/run1") -> Path:
    (root / name).mkdir(parents=True)
    return write_bundle(root / name, m)


def sarif_of(
    repo: Path, groups: list[str | None], capsys: pytest.CaptureFixture[str], **hs_over: Any
) -> tuple[int, dict]:
    m = build(groups, **hs_over)
    put_configs(repo, m)
    bundle = bundle_of(repo, m)
    out = repo / "out.sarif"
    args = ["gate", str(bundle), "--policy", "web-default", "--format", "sarif", "--output", str(out)]
    code = main([*args, "--config-root", "configs"])
    capsys.readouterr()
    return code, json.loads(out.read_text())


def test_a_passing_bundle_validates_and_has_no_results(
    repo: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    code, log = sarif_of(repo, ["X25519MLKEM768"] * 3, capsys)
    validate(log)
    run = log["runs"][0]
    assert code == 0 and run["results"] == [] and run["properties"]["gatePassed"] == 3
    assert run["invocations"] == [{"executionSuccessful": True, "exitCode": 0}]


def test_a_failing_bundle_validates_and_maps_to_error(repo: Path, capsys: pytest.CaptureFixture[str]) -> None:
    code, log = sarif_of(repo, ["X25519MLKEM768", "X25519", "X25519MLKEM768"], capsys)
    validate(log)
    [res] = log["runs"][0]["results"]
    assert code == 1 and res["ruleId"] == "PQGH001" and res["level"] == "error"
    p = res["properties"]
    assert p["observedGroup"] == "X25519" and p["policy"] == "web-default"
    assert len(p["configSha256"]) == 64 and p["profile"] == "browser-like"


def test_a_missing_evidence_bundle_validates_and_maps_to_error(
    repo: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    code, log = sarif_of(repo, ["X25519MLKEM768"] * 3, capsys, verified=False)
    validate(log)
    results = log["runs"][0]["results"]
    assert code == 2 and {r["ruleId"] for r in results} == {"PQGH002"} and len(results) == 3
    assert "OFFER_NOT_VERIFIED" in results[0]["message"]["text"]
    assert log["runs"][0]["invocations"] == [{"executionSuccessful": False, "exitCode": 2}]


def test_the_rule_ids_are_stable_and_every_result_points_at_its_rule(
    repo: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert [r["id"] for r in RULES] == ["PQGH001", "PQGH002", "PQGH101", "PQGH102", "PQGH103"]
    _, log = sarif_of(repo, ["X25519"] * 3, capsys)
    assert log["runs"][0]["results"]
    for res in log["runs"][0]["results"]:
        assert RULES[res["ruleIndex"]]["id"] == res["ruleId"]


def finding(state: str, line: int | None = 7) -> dict[str, Any]:
    return {
        "id": "DEFAULT_KEYWORD_IN_GROUP_LIST", "cve": "CVE-2026-2673", "state": state, "confidence": "LOW",
        "reason": "r", "library": {"name": "OpenSSL", "version": "3.5.5"},
        "configured": [{"line": line, "text": "ssl_ecdh_curve DEFAULT;"}] if line else [],
        "observed_with_profile": "hybrid-deferred" if state != "POSSIBLE" else None,
    }  # fmt: skip


def with_findings(root: Path, states: list[str], lines: list[int | None], copies: bool = False) -> Path:
    m = build(["X25519MLKEM768"] * 3)
    for r, st, ln in zip(m["results"], states, lines, strict=False):
        r["config_findings"] = [finding(st, ln)]
    put_configs(root, m)
    bundle = bundle_of(root, m)
    if copies:
        (bundle / "configs").mkdir()
        for c in m["configs"]:
            (bundle / "configs" / f"{c['id']}{Path(c['path']).suffix}").write_text(
                "ssl_ecdh_curve DEFAULT;\n"
            )
    return bundle


def manifest_of(bundle: Path) -> dict[str, Any]:
    return json.loads((bundle / "manifest.json").read_text())


def locations_ok(log: dict[str, Any]) -> None:
    for res in log["runs"][0]["results"]:
        [loc] = res["locations"]  # exactly one
        uri = loc["physicalLocation"]["artifactLocation"]["uri"]
        assert not uri.startswith("/") and ".." not in uri.split("/") and "\\" not in uri
        assert loc["physicalLocation"]["region"]["startLine"] >= 1


def test_findings_map_possible_to_note_and_observed_to_warning_and_validate(repo: Path) -> None:
    bundle = with_findings(repo, ["POSSIBLE", "OBSERVED", "NOT_EXHIBITED"], [7, 7, 7])
    out = repo / "f.sarif"
    assert (
        main(["report", str(bundle), "--format", "sarif", "--output", str(out), "--config-root", "configs"])
        == 0
    )
    log = json.loads(out.read_text())
    validate(log)
    locations_ok(log)
    run = log["runs"][0]
    by_rule = {r["ruleId"]: r for r in run["results"]}
    assert set(by_rule) == {"PQGH101", "PQGH102"}
    assert by_rule["PQGH101"]["level"] == "note" and by_rule["PQGH102"]["level"] == "warning"
    assert run["properties"]["findingsNotExhibited"] == 1
    p = by_rule["PQGH102"]["properties"]
    assert p["cve"] == "CVE-2026-2673" and p["observedWithProfile"] == "hybrid-deferred"
    assert len(p["configSha256"]) == 64 and p["imageRef"]


# ---- 1. every result has exactly one repo-relative location ------------------------------------------------------


def test_config_root_wins_and_the_recorded_line_is_used_when_the_file_is_unchanged(repo: Path) -> None:
    bundle = with_findings(repo, ["OBSERVED"], [7], copies=True)
    log = build_sarif(manifest_of(bundle), bundle, repo_root=repo, config_root="configs")
    validate(log)
    locations_ok(log)
    phys = log["runs"][0]["results"][0]["locations"][0]["physicalLocation"]
    assert phys["artifactLocation"]["uri"] == "configs/nginx-hybrid-explicit.conf"
    assert phys["region"] == {"startLine": 7}


def test_a_config_that_changed_since_the_run_gets_line_1_not_a_stale_line(repo: Path) -> None:
    bundle = with_findings(repo, ["OBSERVED"], [7])
    (repo / "configs" / "nginx-hybrid-explicit.conf").write_text("something else entirely\n")
    log = build_sarif(manifest_of(bundle), bundle, repo_root=repo, config_root="configs")
    validate(log)
    assert log["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["region"] == {"startLine": 1}


def test_the_bundle_config_copy_is_used_when_no_config_root_is_given(repo: Path) -> None:
    bundle = with_findings(repo, ["OBSERVED"], [7], copies=True)
    log = build_sarif(manifest_of(bundle), bundle, repo_root=repo)
    validate(log)
    phys = log["runs"][0]["results"][0]["locations"][0]["physicalLocation"]
    assert phys["artifactLocation"]["uri"] == "results/run1/configs/nginx-hybrid-explicit.conf"
    assert phys["region"] == {"startLine": 7}


def test_a_bundle_outside_the_repository_is_not_a_usable_location(repo: Path, tmp_path_factory: Any) -> None:
    elsewhere = tmp_path_factory.mktemp("elsewhere")
    bundle = with_findings(elsewhere, ["OBSERVED"], [7], copies=True)
    with pytest.raises(SarifLocationError):
        build_sarif(manifest_of(bundle), bundle, repo_root=repo)


def test_location_uri_is_the_documented_fallback_with_line_1(repo: Path) -> None:
    bundle = with_findings(repo, ["OBSERVED"], [7])
    (repo / "configs" / "nginx-hybrid-explicit.conf").unlink()
    log = build_sarif(manifest_of(bundle), bundle, repo_root=repo, location_uri=_repo_file(repo, "app.conf"))
    validate(log)
    phys = log["runs"][0]["results"][0]["locations"][0]["physicalLocation"]
    assert phys["artifactLocation"]["uri"] == "app.conf" and phys["region"] == {"startLine": 1}


def test_with_no_location_the_library_refuses_instead_of_emitting_a_result_that_would_not_display(
    repo: Path,
) -> None:
    m = build(["X25519"] * 3)
    gate = run_gate(m, None, ["web-default"], KNOWN)
    with pytest.raises(SarifLocationError, match="does not display a result without one"):
        build_sarif(m, None, gate, repo_root=repo)


def test_the_command_exits_2_writes_nothing_and_says_why(
    repo: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    bundle = bundle_of(repo, build(["X25519MLKEM768", "X25519", "X25519MLKEM768"]))
    out = repo / "none.sarif"
    code = main(["gate", str(bundle), "--policy", "web-default", "--format", "sarif", "--output", str(out)])
    err = capsys.readouterr().err
    assert code == 2 and not out.exists()
    assert "GitHub code scanning does not display a result without one" in err
    assert "--config-root" in err and "--location-uri" in err
    assert "FAIL" in err  # the verdict is still shown on stderr
    code = main(["report", str(bundle), "--format", "sarif"])
    assert code == 0  # no findings and nothing to locate: an empty, valid log


def test_a_location_uri_that_is_not_a_file_in_the_repository_is_refused(repo: Path) -> None:
    m = build(["X25519"] * 3)
    gate = run_gate(m, None, ["web-default"], KNOWN)
    for bad in ["missing.conf", "../outside.conf", "/etc/hosts"]:
        with pytest.raises(SarifLocationError):
            build_sarif(m, None, gate, repo_root=repo, location_uri=bad)


def test_gate_sarif_carries_findings_too_and_exit_code_is_unchanged(
    repo: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    bundle = with_findings(repo, ["OBSERVED"], [7])
    args = ["gate", str(bundle), "--policy", "web-default", "--format", "sarif", "--config-root", "configs"]
    code = main(args)
    cap = capsys.readouterr()
    log = json.loads(cap.out)
    validate(log)
    assert code == 0 and [r["ruleId"] for r in log["runs"][0]["results"]] == ["PQGH102"]
    assert "gate exit 0" in cap.err


# ---- 2. primaryLocationLineHash -------------------------------------------------------------------------------------


def hashes(log: dict[str, Any]) -> list[str]:
    for res in log["runs"][0]["results"]:
        assert set(res["partialFingerprints"]) == {"primaryLocationLineHash"}
    return [r["partialFingerprints"]["primaryLocationLineHash"] for r in log["runs"][0]["results"]]


def gate_log(repo: Path, m: dict[str, Any], bundle: Path) -> dict[str, Any]:
    return build_sarif(
        m, bundle, run_gate(m, bundle, ["web-default"], KNOWN), repo_root=repo, config_root="configs"
    )


def test_the_fingerprint_is_primary_location_line_hash_in_githubs_hash_colon_n_form(repo: Path) -> None:
    m = build(["X25519"] * 3)
    put_configs(repo, m)
    log = gate_log(repo, m, bundle_of(repo, m))
    validate(log)
    values = hashes(log)
    assert len(values) == 3 and len(set(values)) == 3
    for v in values:
        digest, n = v.split(":")
        assert len(digest) == 32 and int(digest, 16) >= 0 and n == "1"


def test_two_runs_give_identical_fingerprints_despite_new_run_ids_timestamps_and_bundle_paths(
    repo: Path,
) -> None:
    first = build(["X25519"] * 3)
    put_configs(repo, first)
    second = copy.deepcopy(first)
    second["run"].update(
        id="20271231T235959Z",
        started_utc="2027-12-31T23:59:59+00:00",
        finished_utc="2027-12-31T23:59:59+00:00",
    )
    a = gate_log(repo, first, bundle_of(repo, first, "results/20261209T141629Z"))
    b = gate_log(repo, second, bundle_of(repo, second, "results/20271231T235959Z"))
    assert hashes(a) == hashes(b) and hashes(a)


def test_the_fingerprint_is_stable_for_the_bundle_copy_even_though_its_uri_holds_the_run_id(
    repo: Path,
) -> None:
    one = with_findings(repo, ["OBSERVED"], [7], copies=True)
    m = manifest_of(one)
    two = bundle_of(repo, m, "results/later-run")
    (two / "configs").mkdir()
    (two / "configs" / "nginx-hybrid-explicit.conf").write_text("x\n")
    a = build_sarif(m, one, repo_root=repo)
    b = build_sarif(m, two, repo_root=repo)
    assert hashes(a) == hashes(b)
    assert a["runs"][0]["results"][0]["locations"] != b["runs"][0]["results"][0]["locations"]


def test_the_fingerprint_changes_with_rule_profile_target_and_config_path(repo: Path) -> None:
    m = build(["X25519"] * 3)
    put_configs(repo, m)
    base = hashes(gate_log(repo, m, bundle_of(repo, m)))
    other_path = hashes(
        build_sarif(
            m,
            None,
            run_gate(m, None, ["web-default"], KNOWN),
            repo_root=repo,
            location_uri=_repo_file(repo, "z.conf"),
        )
    )
    assert set(base).isdisjoint(other_path)
    renamed = copy.deepcopy(m)
    for r in renamed["results"]:
        r["baseline"]["profiles"][0]["profile"] = "other-profile"
        r["policy"]["evaluations"][0]["observations"][0]["profile"] = "other-profile"
    assert set(base).isdisjoint(hashes(gate_log(repo, renamed, bundle_of(repo, renamed, "results/r2"))))


def test_the_fingerprint_does_not_depend_on_the_text_of_the_config(repo: Path) -> None:
    """GitHub's own line hash covers the characters after the anchor line, and every result here is anchored at
    line 1 of a whole config, so editing the config would re-identify every alert. Ours must not move."""
    m = build(["X25519"] * 3)
    put_configs(repo, m)
    bundle = bundle_of(repo, m)
    before = hashes(gate_log(repo, m, bundle))
    edited = [f for f in (repo / "configs").rglob("*") if f.is_file()]
    assert edited
    for f in edited:
        f.write_text("# reviewed after the run\n" + f.read_text())
    after = hashes(gate_log(repo, m, bundle))
    assert after == before and len(set(after)) == len(after)


def test_identical_results_in_one_run_are_numbered_so_github_can_tell_them_apart(repo: Path) -> None:
    m = build(["X25519"] * 3)
    put_configs(repo, m)
    gate = run_gate(m, None, ["web-default"], KNOWN)
    gate.lines.append(gate.lines[0])
    log = build_sarif(m, None, gate, repo_root=repo, config_root="configs")
    values = hashes(log)
    assert values[0].endswith(":1") and values[-1].endswith(":2")
    assert values[0].split(":")[0] == values[-1].split(":")[0]


def test_config_root_finds_a_config_by_unique_name_in_a_subdirectory_when_the_recorded_path_is_gone(
    repo: Path,
) -> None:
    bundle = with_findings(repo, ["OBSERVED"], [7])
    (repo / "configs" / "nginx-hybrid-explicit.conf").rename(repo / "configs" / "x.tmp")
    nested = repo / "configs" / "synthetic" / "nginx"
    nested.mkdir(parents=True)
    (repo / "configs" / "x.tmp").rename(nested / "nginx-hybrid-explicit.conf")
    m = manifest_of(bundle)
    m["configs"][0]["path"] = "/elsewhere/on/another/machine/nginx-hybrid-explicit.conf"
    log = build_sarif(m, bundle, repo_root=repo, config_root="configs")
    uri = log["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
    assert uri == "configs/synthetic/nginx/nginx-hybrid-explicit.conf"
