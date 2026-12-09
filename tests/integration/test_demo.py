import json
from pathlib import Path
from typing import Any

from pq_gateway_harness.reporting.diff import diff_runs
from pq_gateway_harness.results.schema import validate_manifest
from tests.integration.conftest import result, run_demo


def test_valid_hybrid_configs_negotiate_hybrid_and_the_mutation_is_detected(
    demo: dict[str, Any],
) -> None:
    for cid in (
        "nginx-hybrid-explicit",
        "nginx-hybrid-default",
        "haproxy-hybrid-explicit",
        "haproxy-errorfile-standard",
        "haproxy-unix-socket-tmpfs",
    ):
        r = result(demo, cid)
        assert r["baseline"]["verdicts"] == [
            "PQ_HYBRID_NEGOTIATED",
            "CLASSICAL_FALLBACK_PRESERVED",
        ], cid
        assert r["mutations"][0]["verdict"] == "MUTATION_DETECTED", cid
        profiles = {p["profile"]: p for p in r["baseline"]["profiles"]}
        assert profiles["browser-like"]["negotiated_group"] == "X25519MLKEM768"
        assert profiles["classical-only"]["negotiated_group"] == "X25519"


def test_configs_that_start_without_pq_are_not_miscounted(demo: dict[str, Any]) -> None:
    for cid in ("nginx-classical-only", "nginx-tls12-only-no-pq"):
        r = result(demo, cid)
        assert "PQ_HYBRID_NOT_NEGOTIATED" in r["baseline"]["verdicts"], cid
        assert r["mutations"][0]["verdict"] == "MUTATION_INVALID", cid


def test_failures_have_the_right_root_cause(demo: dict[str, Any]) -> None:
    expected = {
        "nginx-missing-certificate": ("CONFIG_VALIDATION_ERROR", "missing_certificate"),
        "nginx-missing-include": ("CONFIG_VALIDATION_ERROR", "missing_include"),
        "nginx-unknown-directive": ("CONFIG_VALIDATION_ERROR", "unknown_directive"),
        "haproxy-unix-socket": ("CONFIG_START_FAILED", "unix_socket_runtime_dir"),
    }
    for cid, (verdict, category) in expected.items():
        r = result(demo, cid)
        assert r["baseline"]["verdicts"] == [verdict], cid
        assert r["baseline"]["start"]["failure"]["category"] == category, cid
        assert r["mutations"][0]["verdict"] == "BASELINE_NOT_STARTABLE", cid


def test_bundle_is_complete_and_valid(demo: dict[str, Any]) -> None:
    run_dir = Path(demo["_dir"])
    validate_manifest({k: v for k, v in demo.items() if k != "_dir"})
    for sub in ("configs", "images", "mutations", "clients", "logs", "verdicts"):
        assert any((run_dir / sub).iterdir()), sub
    assert (run_dir / "summary.md").read_text().startswith("# PQ Gateway Harness run")
    r = result(demo, "nginx-hybrid-explicit")
    for p in r["baseline"]["profiles"]:
        assert (run_dir / p["client_log"]).is_file()
    assert (run_dir / r["mutations"][0]["diff_path"]).read_text().startswith("--- ")
    for image in demo["images"]:
        assert image["repo_digests"] and image["tls_library"]["name"] == "OpenSSL"
        assert image["pq_capability"]["capable"] is True


def test_gateways_never_get_a_network(demo: dict[str, Any]) -> None:
    starts = [c["argv"] for c in demo["commands"] if "-d" in c["argv"] and "--name" in c["argv"]]
    assert starts
    for argv in starts:
        assert argv[argv.index("--network") + 1] == "none"
    for c in demo["commands"]:
        if c["argv"][1:2] == ["run"] and "--network" in c["argv"]:
            assert c["argv"][c["argv"].index("--network") + 1] in ("none",) or c["argv"][
                c["argv"].index("--network") + 1
            ].startswith("container:")


def test_same_inputs_give_the_same_behaviour(demo: dict[str, Any], tmp_path: Path) -> None:
    again = run_demo(tmp_path)
    left = {k: v for k, v in demo.items() if k != "_dir"}
    right = {k: v for k, v in again.items() if k != "_dir"}
    assert diff_runs(left, right) == []


def test_a_run_has_no_regressions_against_itself(demo: dict[str, Any]) -> None:
    from pq_gateway_harness.reporting.regress import compare

    doc = {k: v for k, v in demo.items() if k != "_dir"}
    assert compare(doc, doc).findings == []


def _probe(r: dict[str, Any], profile: str, where: str = "baseline") -> dict[str, Any]:
    section = (
        r["baseline"] if where == "baseline" else next(m for m in r["mutations"] if m["mutation"] == where)
    )
    found: dict[str, Any] = next(p for p in section["profiles"] if p["profile"] == profile)
    return found


def test_tls12_only_client_is_accepted_or_refused_and_both_are_recorded(demo: dict[str, Any]) -> None:
    accepted = _probe(result(demo, "nginx-hybrid-explicit"), "tls12-only")
    assert accepted["handshake_ok"] and accepted["tls_version"] == "TLSv1.2"
    assert accepted["supports"] == [] and "nothing about post-quantum" in accepted["explanation"]
    refused = _probe(result(demo, "nginx-tls13-only"), "tls12-only")
    assert not refused["handshake_ok"] and refused["alert"] == 70  # protocol_version
    assert "refused" in refused["explanation"] and "TLS 1.2 clients cannot connect" in refused["explanation"]


def test_every_client_offer_in_every_handshake_matches_its_client_hello(demo: dict[str, Any]) -> None:
    checked = 0
    for r in demo["results"]:
        sections = [r["baseline"], *[m for m in r["mutations"] if m.get("profiles")]]
        for section in sections:
            for p in section["profiles"]:
                assert p["offer_verified"] is True, (r["config_id"], p["profile"], p["offer_problems"])
                checked += 1
    assert checked > 50


def test_pq_only_fails_clearly_when_hybrid_is_removed_and_classical_stays_classical(
    demo: dict[str, Any],
) -> None:
    r = result(demo, "nginx-hybrid-explicit")
    base, after = _probe(r, "pq-only"), _probe(r, "pq-only", "hybrid-removal")
    assert base["hybrid_used"] and base["supports"] == ["PQ_HYBRID_NEGOTIATED"]
    assert not after["handshake_ok"] and after["alert"] == 40 and "alert 40" in after["explanation"]
    classical = _probe(r, "classical-only", "hybrid-removal")
    assert classical["handshake_ok"] and classical["supports"] == ["CLASSICAL_FALLBACK_PRESERVED"]


def test_handshake_records_are_written_to_the_bundle(demo: dict[str, Any]) -> None:
    run_dir = Path(demo["_dir"])
    p = _probe(result(demo, "nginx-hybrid-explicit"), "browser-like")
    record = json.loads((run_dir / p["handshake_record"]).read_text())
    assert record["client_profile"]["groups"] == ["X25519MLKEM768", "X25519", "P-256", "P-384"]
    assert record["observed"]["client_sent"]["groups"][0] == "X25519MLKEM768"
    assert record["observed"]["server_selected_group"] == "X25519MLKEM768"
    assert (run_dir / record["evidence"]["client_transcript"]).is_file()
    assert (run_dir / record["evidence"]["gateway_log"]).is_file()


def test_real_failures_carry_evidence_backed_diagnoses(demo: dict[str, Any]) -> None:
    """Diagnoses come from real nginx and HAProxy failures, with verified conditions and stored evidence."""
    expected = {
        "nginx-missing-include": ("MISSING_FILE", "CONFIG", 8),
        "nginx-unknown-directive": ("UNKNOWN_DIRECTIVE", "CONFIG", 8),
        "nginx-missing-certificate": ("MISSING_CERTIFICATE_OR_KEY", "CONFIG", None),
        "haproxy-unix-socket": ("MISSING_RUNTIME_DIRECTORY", "ENVIRONMENT", 3),
        "haproxy-errorfile-debian-path": ("MISSING_ERRORFILE", "ENVIRONMENT", 10),
    }
    for cid, (category, responsibility, line) in expected.items():
        diag = result(demo, cid)["baseline"]["start"]["diagnosis"]
        assert (diag["category"], diag["owner"]) == (category, responsibility), cid
        assert diag["confidence"] == "HIGH" and diag["verified"], cid
        assert diag["error_lines"] and diag["explanation"] and diag["suggested_action"], cid
        if line is not None:
            assert diag["location"]["line"] == line, cid
        assert diag["evidence"][0]["kind"] == "gateway_output", cid


def test_diagnosis_files_are_in_the_bundle(demo: dict[str, Any]) -> None:
    run_dir = Path(demo["_dir"])
    diag = result(demo, "nginx-missing-include")["baseline"]["start"]["diagnosis"]
    assert diag["path"].startswith("diagnostics/")
    assert (run_dir / diag["path"]).is_file()


def test_bundle_provenance_is_complete(demo: dict[str, Any]) -> None:
    env = json.loads((Path(demo["_dir"]) / "environment.json").read_text())
    assert demo["environment"] == env
    assert env["result_schema_version"] == demo["schema_version"] == "1.2"
    assert env["harness"]["version"] and "dirty" in env["harness"]["git"]
    assert env["host"]["kernel"] and env["host"]["arch"] and env["timestamp_utc"].endswith("+00:00")
    assert env["docker"]["server_version"] and env["docker"]["storage_driver"]
    assert env["mutation_registry"]["catalog_sha256"] and env["mutation_registry"]["ids"]
    assert {p["id"] for p in env["client_profiles"]} >= {"browser-like", "classical-only"}
    for image in env["images"]:
        assert image["digest"] and image["gateway_version"] and image["tls_library"]["version"], image["ref"]
        assert image["build_flags"]["text"], image["ref"]


def test_diagnose_writes_the_same_versioned_facts_format_as_the_recorder_tool() -> None:
    from pq_gateway_harness.config.project import DEFAULT_CLIENT_IMAGE
    from pq_gateway_harness.diagnose import diagnose
    from pq_gateway_harness.docker.runner import Docker
    from pq_gateway_harness.knowledge import Knowledge, load_knowledge

    docker = Docker()
    doc = diagnose(docker, DEFAULT_CLIENT_IMAGE, ["haproxy:3.2"])
    assert doc["schema_version"] == 1 and doc["tool"] == "pq-gateway-harness diagnose"
    entry = doc["images"][0]
    assert entry["present"] and "pq_capability" in entry and entry["tls_library"]["version"]
    recorded = next(i for i in load_knowledge().images if i.ref == "haproxy:3.2")
    # the same facts as the committed ones, measured by the same code
    assert entry["paths"]["/usr/local/etc/haproxy/errors/400.http"] is True
    assert entry["paths"]["/run/haproxy"] is False
    assert entry["keywords"]["ssl-default-server-curves"]["accepted"] is True
    assert recorded.paths["/run/haproxy"] is False and recorded.digest == entry["digest"]
    assert Knowledge(doc).images[0].gateway == "haproxy"  # loadable as knowledge


def test_coverage_json_is_in_the_bundle_valid_and_denominator_is_hybrid_baselines_only(
    demo: dict[str, Any],
) -> None:
    from pq_gateway_harness.results.schema import validate_coverage

    cov = json.loads((Path(demo["_dir"]) / "coverage.json").read_text())
    validate_coverage(cov)
    assert "not a security score" in cov["label"] and demo["coverage"]["totals"] == cov["totals"]
    hr = next(m for m in cov["mutations"] if m["id"] == "hybrid-removal")
    negotiated = sum(1 for r in demo["results"] if any(p["hybrid_used"] for p in r["baseline"]["profiles"]))
    assert hr["applicable"] == negotiated and hr["applicable"] == hr["detected"] + hr["not_detected"]
    assert hr["not_applicable"] == len(demo["results"]) - negotiated
    reasons = {c["not_applicable_reason"] for c in cov["cells"] if c["state"] == "NOT_APPLICABLE"}
    assert {"BASELINE_NOT_STARTED", "NO_PQ_TO_LOSE"} <= reasons  # never folded into passes or misses


def test_report_and_summary_show_coverage_and_diff_shows_coverage_changes(
    demo: dict[str, Any], tmp_path: Path
) -> None:
    from pq_gateway_harness.reporting.summary import render_terminal

    run_dir = Path(demo["_dir"])
    assert "MUTATION COVERAGE (harness-quality metric, not a security score)" in render_terminal(demo)
    summary = (run_dir / "summary.md").read_text()
    assert "## Mutation coverage" in summary and "not a security score" in summary
    changed = json.loads(json.dumps(demo))
    cell = next(r for r in changed["results"] if r["config_id"] == "nginx-hybrid-explicit")
    cell["mutations"][0].update(verdict="MUTATION_NOT_DETECTED", coverage_state="NOT_DETECTED")
    assert any(c["change"].startswith("mutation coverage") for c in diff_runs(demo, changed))


def test_every_mutation_record_carries_coverage_state_and_keeps_its_observed_verdict(
    demo: dict[str, Any],
) -> None:
    from pq_gateway_harness.reporting.coverage import classify_cell

    for r in demo["results"]:
        for m in r["mutations"]:
            assert m["coverage_state"] in ("DETECTED", "NOT_DETECTED", "NOT_APPLICABLE")
            assert (m["coverage_state"] == "NOT_APPLICABLE") == (m["coverage_reason"] is not None)
            assert classify_cell(r, m)[:2] == (m["coverage_state"], m["coverage_reason"])
            if m["coverage_reason"] == "NO_PQ_TO_LOSE":
                assert m["verdict"] == "MUTATION_INVALID"  # hybrid-removal's own verdict, not rewritten
    cov = json.loads((Path(demo["_dir"]) / "coverage.json").read_text())
    assert cov["derived_from"] == "manifest"


def test_verify_accepts_a_real_bundle_and_catches_tampering(demo: dict[str, Any], tmp_path: Path) -> None:
    import shutil

    from pq_gateway_harness.cli.main import main

    run_dir = Path(demo["_dir"])
    assert main(["verify", str(run_dir)]) == 0
    copy = tmp_path / "copy"
    shutil.copytree(run_dir, copy)
    cov = json.loads((copy / "coverage.json").read_text())
    cell = next(c for c in cov["cells"] if c["state"] == "DETECTED")
    cell["state"] = "NOT_DETECTED"
    (copy / "coverage.json").write_text(json.dumps(cov))
    assert main(["verify", str(copy)]) == 1
