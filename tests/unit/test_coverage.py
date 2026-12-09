import copy
from typing import Any

import jsonschema
import pytest

from pq_gateway_harness.reporting.coverage import (
    LABEL,
    compute_coverage,
    diff_coverage,
    render_markdown_coverage,
    render_terminal_coverage,
)
from pq_gateway_harness.results.schema import validate_coverage


def prof(name: str, group: str | None, hybrid: bool = False) -> dict[str, Any]:
    ok = group is not None
    return {"profile": name, "handshake_ok": ok, "tls_version": "TLSv1.3" if ok else None,
            "negotiated_group": group, "hybrid_used": hybrid}  # fmt: skip


HYBRID = [prof("browser-like", "X25519MLKEM768", True), prof("classical-only", "X25519")]
CLASSICAL = [prof("browser-like", "X25519"), prof("classical-only", "X25519")]
LOST = [prof("browser-like", "X25519"), prof("classical-only", "X25519")]


def mutation(mid: str, verdict: str, *, applied: bool = True, profiles: list[Any] | None = None,
             started: bool = True, via: str | None = None, reason: str = "r") -> dict[str, Any]:  # fmt: skip
    return {"mutation": mid, "description": mid, "applied": applied, "verdict": verdict, "reason": reason,
            "detected_via": via, "profiles": profiles or [], "start": {"started": started} if applied else None}  # fmt: skip


def result(cid: str, baseline_started: bool, baseline: list[Any], muts: list[dict[str, Any]],
           image: str = "nginx:1.29") -> dict[str, Any]:  # fmt: skip
    return {"config_id": cid, "image_ref": image,
            "baseline": {"start": {"started": baseline_started}, "profiles": baseline, "verdicts": []},
            "mutations": muts}  # fmt: skip


def manifest(results: list[dict[str, Any]]) -> dict[str, Any]:
    return {"run": {"id": "r1"}, "configs": [{"id": r["config_id"], "sha256": r["config_id"] * 8} for r in results],
            "results": results}  # fmt: skip


def scenario() -> dict[str, Any]:
    return manifest([
        # baseline negotiated hybrid; mutation applied and detected
        result("a", True, HYBRID, [mutation("hybrid-removal", "MUTATION_DETECTED", profiles=LOST, via="client_behaviour")]),
        # baseline negotiated hybrid; applied but nothing changed
        result("b", True, HYBRID, [mutation("hybrid-removal", "MUTATION_NOT_DETECTED", profiles=HYBRID)]),
        # baseline started but negotiated no hybrid: nothing to remove
        result("c", True, CLASSICAL, [mutation("hybrid-removal", "MUTATION_INVALID", reason="no hybrid")]),
        # baseline did not start
        result("d", False, [], [mutation("hybrid-removal", "BASELINE_NOT_STARTABLE", applied=False)]),
        # mutation did not apply
        result("e", True, HYBRID, [mutation("hybrid-removal", "MUTATION_INVALID", applied=False, reason="no PQ group")]),
        # mutated config did not start although it was not meant to break
        result("f", True, HYBRID, [mutation("hybrid-removal", "MUTATION_INVALID", started=False)]),
    ])  # fmt: skip


def cell(cov: dict[str, Any], cid: str, mid: str = "hybrid-removal") -> dict[str, Any]:
    return next(c for c in cov["cells"] if c["config_id"] == cid and c["mutation"] == mid)


def test_coverage_math_counts_only_applicable_cells_in_the_denominator() -> None:
    cov = compute_coverage(scenario())
    hr = cov["mutations"][0]
    assert (hr["applicable"], hr["detected"], hr["not_detected"], hr["not_applicable"]) == (2, 1, 1, 4)
    assert hr["detection_rate"] == 0.5
    assert cov["totals"]["detection_rate"] == 0.5 and cov["totals"]["cells"] == 6


def test_not_applicable_reasons_are_distinguished_and_never_pass_or_miss() -> None:
    cov = compute_coverage(scenario())
    expected = {
        "c": "NO_PQ_TO_LOSE",
        "d": "BASELINE_NOT_STARTED",
        "e": "NOT_APPLIED",
        "f": "MUTATED_NOT_STARTED",
    }
    for cid, reason in expected.items():
        c = cell(cov, cid)
        assert (c["state"], c["not_applicable_reason"]) == ("NOT_APPLICABLE", reason), cid
    assert cov["mutations"][0]["not_applicable_by_reason"] == {
        "BASELINE_NOT_STARTED": 1, "MUTATED_NOT_STARTED": 1, "NOT_APPLIED": 1, "NO_PQ_TO_LOSE": 1,
    }  # fmt: skip
    assert cell(cov, "a")["not_applicable_reason"] is None


def test_classical_first_without_a_hybrid_baseline_is_no_pq_to_lose() -> None:
    m = manifest(
        [
            result(
                "c",
                True,
                CLASSICAL,
                [mutation("classical-first", "MUTATION_NOT_DETECTED", profiles=CLASSICAL)],
            )
        ]
    )
    c = cell(compute_coverage(m), "c", "classical-first")
    assert (c["state"], c["not_applicable_reason"]) == ("NOT_APPLICABLE", "NO_PQ_TO_LOSE")


def test_classical_first_that_did_negotiate_hybrid_stays_a_genuine_miss() -> None:
    m = manifest(
        [result("h", True, HYBRID, [mutation("classical-first", "MUTATION_NOT_DETECTED", profiles=HYBRID)])]
    )
    c = cell(compute_coverage(m), "h", "classical-first")
    assert (c["state"], c["not_applicable_reason"]) == ("NOT_DETECTED", None)


def test_classical_first_that_changed_something_is_still_detected_without_a_hybrid_baseline() -> None:
    changed = [prof("browser-like", "X25519"), prof("classical-only", None)]
    m = manifest(
        [result("c", True, CLASSICAL, [mutation("classical-first", "MUTATION_DETECTED", profiles=changed)])]
    )
    assert cell(compute_coverage(m), "c", "classical-first")["state"] == "DETECTED"


def test_no_classical_fallback_never_uses_no_pq_to_lose() -> None:
    nothing = [prof("browser-like", None), prof("classical-only", None)]  # every baseline handshake failed
    m = manifest([
        result("t", True, nothing, [mutation("no-classical-fallback", "MUTATION_NOT_DETECTED", profiles=nothing)]),
        result("n", True, CLASSICAL, [mutation("no-classical-fallback", "MUTATION_NOT_DETECTED", profiles=CLASSICAL)]),
    ])  # fmt: skip
    cov = compute_coverage(m)
    t = cell(cov, "t", "no-classical-fallback")
    assert (t["state"], t["not_applicable_reason"]) == ("NOT_APPLICABLE", "NO_OBSERVABLE_BASELINE")
    n = cell(cov, "n", "no-classical-fallback")  # handshakes completed and nothing changed: a real miss
    assert (n["state"], n["not_applicable_reason"]) == ("NOT_DETECTED", None)
    assert "NO_PQ_TO_LOSE" not in {
        c["not_applicable_reason"] for c in cov["cells"] if c["mutation"] == "no-classical-fallback"
    }


def test_no_observable_baseline_does_not_hide_a_detection_or_a_breaking_mutation() -> None:
    nothing = [prof("browser-like", None), prof("classical-only", None)]
    seen = [prof("browser-like", None), prof("classical-only", "X25519")]  # a handshake now completes
    m = manifest([
        result("d", True, nothing, [mutation("no-classical-fallback", "MUTATION_DETECTED", profiles=seen)]),
        result("b", True, nothing, [mutation("invalid-group", "MUTATION_NOT_DETECTED", profiles=nothing)]),
    ])  # fmt: skip
    cov = compute_coverage(m)
    assert cell(cov, "d", "no-classical-fallback")["state"] == "DETECTED"
    assert cell(cov, "b", "invalid-group")["state"] == "NOT_DETECTED"  # breaking: judged on rejection


def test_new_reason_is_schema_valid_and_outside_the_denominator() -> None:
    nothing = [prof("browser-like", None)]
    m = manifest(
        [result("t", True, nothing, [mutation("no-tls13", "MUTATION_NOT_DETECTED", profiles=nothing)])]
    )
    cov = compute_coverage(m)
    validate_coverage(cov)
    row = cov["mutations"][0]
    assert row["applicable"] == 0 and row["not_applicable_by_reason"] == {"NO_OBSERVABLE_BASELINE": 1}


def test_a_mutation_with_nothing_applicable_has_no_rate_not_zero() -> None:
    m = manifest(
        [result("d", False, [], [mutation("hybrid-removal", "BASELINE_NOT_STARTABLE", applied=False)])]
    )
    cov = compute_coverage(m)
    assert cov["mutations"][0]["detection_rate"] is None and cov["totals"]["detection_rate"] is None
    assert "n/a" in render_terminal_coverage(cov)


def test_profile_effects_report_what_actually_changed() -> None:
    cov = compute_coverage(scenario())
    a = {e["profile"]: e for e in cov["profile_effects"] if e["config_id"] == "a"}
    assert a["browser-like"]["changed"] is True and a["browser-like"]["baseline"] == "TLSv1.3 X25519MLKEM768"
    assert a["classical-only"]["changed"] is False
    b = [e for e in cov["profile_effects"] if e["config_id"] == "b"]
    assert b and not any(e["changed"] for e in b)  # applicable but unobserved: not detected
    assert not [e for e in cov["profile_effects"] if e["config_id"] in "cdef"]  # not applicable: no effects


def test_a_rejected_config_changes_every_profile() -> None:
    m = manifest(
        [
            result(
                "a",
                True,
                HYBRID,
                [mutation("remove-cert", "MUTATION_DETECTED", started=False, via="config_start_failed")],
            )
        ]
    )
    effects = compute_coverage(m)["profile_effects"]
    assert {e["profile"] for e in effects} == {"browser-like", "classical-only"}
    assert all(e["changed"] and e["via"] == "config_start_failed" for e in effects)


def test_coverage_document_is_schema_valid_and_labelled() -> None:
    cov = compute_coverage(scenario())
    validate_coverage(cov)
    assert cov["label"] == LABEL and "not a security score" in cov["label"]
    bad = copy.deepcopy(cov)
    bad["label"] = "security score"
    with pytest.raises(jsonschema.ValidationError):
        validate_coverage(bad)
    bad = copy.deepcopy(cov)
    bad["cells"][0]["state"] = "PASS"
    with pytest.raises(jsonschema.ValidationError):
        validate_coverage(bad)


def test_renderings_carry_the_label_and_keep_not_applicable_separate() -> None:
    cov = compute_coverage(scenario())
    term = render_terminal_coverage(cov)
    md = "\n".join(render_markdown_coverage(cov))
    for text in (term, md):
        assert "not a security score" in text
    assert "1/2" in term and "4 (1 baseline not started" in term
    assert "never counted as a pass or a miss" in term and "never counted as a pass or a miss" in md
    assert "NO_PQ_TO_LOSE" in md


def test_diff_shows_coverage_changes_between_runs() -> None:
    a = compute_coverage(scenario())
    changed = scenario()
    changed["results"][1]["mutations"][0] = mutation(
        "hybrid-removal", "MUTATION_DETECTED", profiles=LOST, via="client_behaviour"
    )
    changed["results"][3]["baseline"]["start"]["started"] = True
    changed["results"][3]["mutations"][0] = mutation(
        "hybrid-removal", "MUTATION_DETECTED", profiles=LOST, via="client_behaviour"
    )
    b = compute_coverage(changed)
    changes = diff_coverage(a, b)
    by = {c["subject"]: c for c in changes}
    assert by["b on nginx:1.29: hybrid-removal"]["to"] == "DETECTED"
    assert by["d on nginx:1.29: hybrid-removal"]["from"] == "NOT_APPLICABLE (BASELINE_NOT_STARTED)"
    assert by["overall"]["from"] == "1/2" and by["overall"]["to"] == "3/3"
    assert diff_coverage(a, a) == []


def test_shadowed_is_not_applicable_never_a_miss_and_outside_the_denominator() -> None:
    shadowed = mutation("hybrid-removal", "MUTATION_INVALID", profiles=HYBRID)
    shadowed["shadowed"] = "ssl_conf_command Groups overrides it"
    m = manifest([
        result("a", True, HYBRID, [mutation("hybrid-removal", "MUTATION_DETECTED", profiles=LOST, via="client_behaviour")]),
        result("s", True, HYBRID, [shadowed]),
    ])  # fmt: skip
    cov = compute_coverage(m)
    validate_coverage(cov)
    c = cell(cov, "s")
    assert (c["state"], c["not_applicable_reason"]) == ("NOT_APPLICABLE", "SHADOWED")
    hr = cov["mutations"][0]
    assert (hr["applicable"], hr["detected"], hr["not_detected"]) == (1, 1, 0)
    assert hr["not_applicable_by_reason"] == {"SHADOWED": 1}
    assert not [e for e in cov["profile_effects"] if e["config_id"] == "s"]
    assert "SHADOWED" in "\n".join(render_markdown_coverage(cov))


def test_diff_collapses_cells_present_in_only_one_run_unless_verbose() -> None:
    from pq_gateway_harness.reporting.diff import render_diff

    full = scenario()
    small = manifest([full["results"][0]])  # run B has only config a; run A has a..f
    a, b = compute_coverage(full), compute_coverage(small)
    summary = diff_coverage(a, b)
    only_a = [c for c in summary if c["change"] == "present only in run A"]
    assert len(only_a) == 1 and only_a[0]["subject"] == "5 coverage cells"
    assert "hybrid-removal" in only_a[0]["detail"] and "--verbose" in only_a[0]["detail"]
    assert not [c for c in summary if "only in run" in c["change"] and c["change"] != "present only in run A"]
    verbose = diff_coverage(a, b, verbose=True)
    assert len([c for c in verbose if c["change"] == "coverage cell only in run A"]) == 5
    assert not any(c["change"] == "present only in run A" for c in verbose)
    text = render_diff(summary)
    assert "5 coverage cells: present only in run A: mutations: hybrid-removal" in text
    assert text.count("only in run A") == 1


def test_diff_with_nothing_missing_has_no_collapsed_line() -> None:
    a = compute_coverage(scenario())
    assert not [c for c in diff_coverage(a, a) if "only in run" in c["change"]]


def test_markdown_groups_changed_profiles_by_config_and_omits_unchanged_ones() -> None:
    md = "\n".join(render_markdown_coverage(compute_coverage(scenario())))
    assert "**a** on `nginx:1.29`" in md and md.count("**a** on") == 1  # one block per config
    block = md.split("**a** on `nginx:1.29`")[1].split("**")[0]
    assert "browser-like" in block and "classical-only" not in block  # only the changed profile
    assert "**b** on" not in md and "**c** on" not in md  # no changed profile, so no block
    assert "| Config | Image | Profile |" not in md  # the old one-row-per-profile table is gone
    none = "\n".join(render_markdown_coverage(compute_coverage(manifest([scenario()["results"][1]]))))
    assert "No mutation changed any profile's outcome" in none


# ---- coverage_state / coverage_reason written into the manifest ---------------------------


def test_recorded_coverage_fields_are_used_and_the_verdict_is_left_alone() -> None:
    m = scenario()
    rec = m["results"][2]["mutations"][0]  # config c: baseline negotiated no hybrid
    rec.update(coverage_state="NOT_APPLICABLE", coverage_reason="NO_PQ_TO_LOSE")
    cov = compute_coverage(m)
    assert rec["verdict"] == "MUTATION_INVALID"  # unchanged: the observation
    assert cell(cov, "c")["not_applicable_reason"] == "NO_PQ_TO_LOSE"
    assert cov["derived_from"] == "mixed"  # only one record carries the fields


def test_a_recorded_state_wins_over_recomputation() -> None:
    m = scenario()
    m["results"][1]["mutations"][0].update(
        coverage_state="DETECTED", coverage_reason=None
    )  # b was NOT_DETECTED
    assert cell(compute_coverage(m), "b")["state"] == "DETECTED"


def test_older_manifests_without_the_fields_are_recomputed() -> None:
    cov = compute_coverage(scenario())
    assert cov["derived_from"] == "recomputed" and cell(cov, "c")["not_applicable_reason"] == "NO_PQ_TO_LOSE"


def test_classify_cell_is_what_gets_recorded() -> None:
    from pq_gateway_harness.reporting.coverage import classify_cell

    m = scenario()
    for r in m["results"]:
        for mut in r["mutations"]:
            state, reason, _ = classify_cell(r, mut)
            mut.update(coverage_state=state, coverage_reason=reason)
    recorded = compute_coverage(m)
    assert recorded["derived_from"] == "manifest"
    assert recorded["cells"] == [{**c} for c in recorded["cells"]]
    plain = compute_coverage(scenario())
    assert [(c["state"], c["not_applicable_reason"]) for c in recorded["cells"]] == [
        (c["state"], c["not_applicable_reason"]) for c in plain["cells"]
    ]
