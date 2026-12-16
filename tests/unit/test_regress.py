import copy
import json
from pathlib import Path
from typing import Any

from pq_gateway_harness.reporting.regress import compare, config_keys, render

FIX = Path(__file__).parent.parent / "fixtures" / "manifest_example.json"


def load() -> dict[str, Any]:
    return json.loads(FIX.read_text())


def result(doc: dict[str, Any], cid: str = "nginx-hybrid-explicit") -> dict[str, Any]:
    found: dict[str, Any] = next(r for r in doc["results"] if r["config_id"] == cid)
    return found


def kinds(doc_old: dict[str, Any], doc_new: dict[str, Any]) -> list[tuple[str, str]]:
    return [(f.kind, f.message) for f in compare(doc_old, doc_new).findings]


def test_identical_runs_have_no_findings() -> None:
    cmp = compare(load(), load())
    assert cmp.findings == [] and "no differences" in render(cmp, "base")


def test_losing_origin_hybrid_or_gaining_a_split_is_a_regression() -> None:
    old, new = load(), load()
    result(old)["baseline"]["verdicts"] = [
        "PQ_HYBRID_NEGOTIATED",
        "CLASSICAL_FALLBACK_PRESERVED",
        "ORIGIN_LEG_HYBRID",
    ]
    result(new)["baseline"]["verdicts"] = [
        "PQ_HYBRID_NEGOTIATED",
        "CLASSICAL_FALLBACK_PRESERVED",
        "ORIGIN_LEG_NOT_HYBRID",
        "CLIENT_HYBRID_ORIGIN_NOT_HYBRID",
    ]
    found = kinds(old, new)
    assert ("regression", "lost: origin-leg hybrid key exchange") in found
    assert ("regression", "client hybrid with a classical origin leg (split)") in found


def test_lost_hybrid_is_a_regression() -> None:
    new = load()
    r = result(new)
    r["baseline"]["verdicts"] = ["PQ_HYBRID_NOT_NEGOTIATED", "CLASSICAL_FALLBACK_PRESERVED"]
    assert ("regression", "lost: hybrid key exchange negotiated") in kinds(load(), new)


def test_lost_fallback_and_failed_handshake_are_regressions() -> None:
    new = load()
    r = result(new)
    r["baseline"]["verdicts"] = ["PQ_HYBRID_NEGOTIATED"]
    for p in r["baseline"]["profiles"]:
        if p["profile"] == "classical-only":
            p["handshake_ok"] = False
    found = kinds(load(), new)
    assert ("regression", "lost: classical fallback") in found
    assert ("regression", "client classical-only: handshake now fails") in found


def test_config_that_stops_starting_is_a_regression() -> None:
    new = load()
    r = result(new)
    r["baseline"]["verdicts"] = ["CONFIG_VALIDATION_ERROR"]
    r["baseline"]["start"]["failure"] = {"category": "missing_include", "summary": "x", "hint": "y"}
    [(kind, msg)] = kinds(load(), new)
    assert kind == "regression" and "missing_include" in msg


def test_mutation_detection_lost_is_a_regression_and_gained_is_an_improvement() -> None:
    new = load()
    result(new)["mutations"][0]["verdict"] = "MUTATION_NOT_DETECTED"
    assert any(k == "regression" and "no longer detected" in m for k, m in kinds(load(), new))
    assert any(k == "improvement" and "now detected" in m for k, m in kinds(new, load()))


def test_fixing_a_broken_config_is_an_improvement_not_a_regression() -> None:
    assert [k for k, _ in kinds(_broken(), load())].count("regression") == 0
    assert any(k == "improvement" for k, _ in kinds(_broken(), load()))


def _broken() -> dict[str, Any]:
    doc = load()
    r = result(doc)
    r["baseline"]["verdicts"] = ["CONFIG_VALIDATION_ERROR"]
    r["baseline"]["start"]["failure"] = {"category": "missing_include", "summary": "x", "hint": "y"}
    return doc


def test_a_config_dropped_from_the_run_is_a_regression_a_new_one_is_not() -> None:
    new = load()
    new["results"] = [r for r in new["results"] if r["config_id"] != "nginx-hybrid-explicit"]
    assert [k for k, _ in kinds(load(), new)] == ["regression"]
    assert [k for k, _ in kinds(new, load())] == ["info"]


def test_edited_config_with_hash_id_still_matches_by_file_name() -> None:
    old, new = load(), load()
    for doc, suffix in ((old, "aaaaaaaaaaaa"), (new, "bbbbbbbbbbbb")):
        c = next(c for c in doc["configs"] if c["id"] == "nginx-hybrid-explicit")
        res = result(doc)
        c["id"] = c["content_id"] = res["config_id"] = f"nginx-{suffix}"
        c["path"] = "/work/edge/nginx.conf"
    result(new, "nginx-bbbbbbbbbbbb")["baseline"]["verdicts"] = ["PQ_HYBRID_NOT_NEGOTIATED"]
    assert config_keys(old)["nginx-aaaaaaaaaaaa"] == "nginx.conf"
    assert ("regression", "lost: hybrid key exchange negotiated") in kinds(old, new)


def test_image_and_client_changes_are_informational_only() -> None:
    new = copy.deepcopy(load())
    new["images"][0]["id"] = "sha256:other"
    new["images"][0]["gateway_version"] = "9.9.9"
    new["client_image"]["openssl_version"] = "OpenSSL 9"
    found = compare(load(), new).findings
    assert found and {f.kind for f in found} == {"info"}
