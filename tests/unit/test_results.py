import copy
import json
from pathlib import Path

import jsonschema
import pytest

from pq_gateway_harness.reporting.diff import diff_runs, render_diff
from pq_gateway_harness.reporting.redact import redact_bundle, scrub
from pq_gateway_harness.reporting.summary import render_markdown, render_terminal
from pq_gateway_harness.results.schema import validate_manifest

FIX = Path(__file__).parent.parent / "fixtures" / "manifest_example.json"


def manifest() -> dict:  # type: ignore[type-arg]
    return json.loads(FIX.read_text())


def test_example_manifest_matches_the_schema() -> None:
    validate_manifest(manifest())


def test_schema_rejects_an_unknown_verdict() -> None:
    doc = manifest()
    doc["results"][0]["baseline"]["verdicts"].append("SECURE")
    with pytest.raises(jsonschema.ValidationError):
        validate_manifest(doc)


def test_schema_requires_the_digest_of_the_config() -> None:
    doc = manifest()
    doc["configs"][0]["sha256"] = "nothex"
    with pytest.raises(jsonschema.ValidationError):
        validate_manifest(doc)


def test_markdown_report_warns_against_over_reading() -> None:
    text = render_markdown(manifest())
    assert "Interpreting results" in text and "not a security assessment" in text
    assert "Nothing here certifies a system as secure" in text


def test_terminal_report_lists_every_result() -> None:
    text = render_terminal(manifest())
    for cid in ("nginx-hybrid-explicit", "nginx-missing-include", "haproxy-unix-socket"):
        assert cid in text
    assert "unix_socket_runtime_dir" in text and "not a security assessment" in text


def test_diff_of_identical_runs_is_empty() -> None:
    assert diff_runs(manifest(), manifest()) == []
    assert "No behavioural differences" in render_diff([])


def test_diff_reports_a_lost_hybrid_group() -> None:
    a, b = manifest(), copy.deepcopy(manifest())
    result = next(r for r in b["results"] if r["config_id"] == "nginx-hybrid-explicit")
    for p in result["baseline"]["profiles"]:
        if p["profile"] == "browser-like":
            p["negotiated_group"] = "X25519"
    result["baseline"]["verdicts"] = ["PQ_HYBRID_NOT_NEGOTIATED"]
    changes = diff_runs(a, b)
    assert {c["change"] for c in changes} >= {"baseline verdicts", "client browser-like"}


def test_scrub_masks_hosts_ips_and_paths_but_keeps_the_harness_name() -> None:
    text = "peer 10.1.2.3 api.example.com /Users/alice/conf app.test fe80:0:0:1::2"
    out = scrub(text)
    assert "10.1.2.3" not in out and "api.example.com" not in out and "/Users/alice" not in out
    assert "app.test" in out
    assert scrub("2026-12-09T15:30:45") == "2026-12-09T15:30:45"  # timestamps are not addresses


def test_redact_removes_configs_and_marks_the_manifest(tmp_path: Path) -> None:
    run = tmp_path / "run"
    for sub in ("configs", "mutations", "logs", "clients", "verdicts", "images"):
        (run / sub).mkdir(parents=True)
    (run / "configs" / "a.conf").write_text("server_name secret.corp.example.com;")
    (run / "mutations" / "a.diff").write_text("-server_name secret.corp.example.com;")
    (run / "mutations" / "a.conf").write_text("server_name secret.corp.example.com;")
    (run / "logs" / "x.log").write_text("connect from 192.168.1.9 to secret.corp.example.com")
    (run / "manifest.json").write_text(FIX.read_text())
    out = redact_bundle(run)
    assert not (out / "configs").exists() and not (out / "mutations" / "a.conf").exists()
    assert "secret.corp" not in (out / "logs" / "x.log").read_text()
    assert "secret.corp" not in (out / "mutations" / "a.diff").read_text()
    doc = json.loads((out / "manifest.json").read_text())
    assert doc["run"]["redacted"] is True
    validate_manifest(doc)
    assert (run / "configs" / "a.conf").exists()  # the original bundle is untouched


def test_report_refuses_an_unknown_schema(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    from pq_gateway_harness.cli.main import main

    doc = manifest()
    doc["schema_version"] = "9.9"
    bundle = tmp_path / "bundle"
    bundle.mkdir()
    (bundle / "manifest.json").write_text(json.dumps(doc))
    assert main(["report", str(bundle)]) == 2
    err = capsys.readouterr().err
    assert "not one this harness reads" in err


def test_schema_accepts_origin_leg_fields() -> None:
    doc = manifest()
    doc["schema_version"] = "1.6"
    doc["results"][0]["baseline"]["origin_leg"] = {
        "enabled": True,
        "origin_started": True,
        "origin_group": "X25519",
        "split": True,
    }
    doc["results"][0]["baseline"]["verdicts"].extend(
        ["ORIGIN_LEG_NOT_HYBRID", "CLIENT_HYBRID_ORIGIN_NOT_HYBRID"]
    )
    validate_manifest(doc)


def test_schema_1_0_bundle_without_diagnosis_still_loads_and_renders() -> None:
    from pq_gateway_harness.reporting.summary import render_terminal

    doc = manifest()
    assert doc["schema_version"] == "1.0" and "environment" not in doc
    validate_manifest(doc)
    assert render_terminal(doc) and render_markdown(doc)
    assert "Startup failures" not in render_markdown(doc)  # no diagnosis section for old bundles


def test_diagnosis_category_alias_is_derived_from_the_pattern_category() -> None:
    from pq_gateway_harness.diagnostics.model import CATEGORIES

    schema = json.loads(
        (Path(__file__).parents[2] / "src/pq_gateway_harness/results/manifest.schema.json").read_text()
    )
    props = schema["$defs"]["start"]["properties"]["diagnosis"]["properties"]
    assert "Derived alias" in props["category"]["description"]
    assert "Canonical" in props["pattern_category"]["description"]
    assert "UNKNOWN_STARTUP_FAILURE" in CATEGORIES
