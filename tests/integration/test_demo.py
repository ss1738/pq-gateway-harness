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
