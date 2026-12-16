from pq_gateway_harness.docker.classify import FailureInfo
from pq_gateway_harness.docker.session import ConfigRun, StartInfo
from pq_gateway_harness.mutations.catalog import MUTATIONS
from pq_gateway_harness.results.verdicts import baseline_verdicts, mutation_verdict
from pq_gateway_harness.tls.parse import ProbeOutcome


def probe(name: str, ok: bool = True, group: str | None = "X25519", hybrid: bool = False) -> ProbeOutcome:
    return ProbeOutcome(
        name,
        ok,
        "TLSv1.3" if ok else None,
        negotiated_group=group if ok else None,
        hybrid_used=hybrid,
        alert=None if ok else 40,
        connected=True,
        offers_pq=name in ("pq-only", "browser-like"),
    )


def started(*profiles: ProbeOutcome) -> ConfigRun:
    return ConfigRun("k", StartInfo(True), list(profiles))


def failed(phase: str, category: str) -> ConfigRun:
    return ConfigRun("k", StartInfo(False, phase, failure=FailureInfo(category, "line", "hint")))


HYBRID = [
    probe("pq-only", group="X25519MLKEM768", hybrid=True),
    probe("browser-like", group="X25519MLKEM768", hybrid=True),
    probe("classical-only"),
]
CLASSICAL = [probe("pq-only", ok=False), probe("browser-like"), probe("classical-only")]


def test_hybrid_and_fallback() -> None:
    v, _ = baseline_verdicts(started(*HYBRID), {"capable": True})
    assert v == ["PQ_HYBRID_NEGOTIATED", "CLASSICAL_FALLBACK_PRESERVED"]


def test_started_but_no_pq() -> None:
    v, details = baseline_verdicts(started(*CLASSICAL), {"capable": True})
    assert v == ["PQ_HYBRID_NOT_NEGOTIATED", "CLASSICAL_FALLBACK_PRESERVED"]
    assert "pq_client_results" in details


def test_image_without_ml_kem() -> None:
    v, _ = baseline_verdicts(started(*CLASSICAL), {"capable": False, "evidence": "OpenSSL 3.0"})
    assert v[0] == "IMAGE_CAPABILITY_MISSING"


def test_fallback_lost() -> None:
    run = started(probe("pq-only", group="X25519MLKEM768", hybrid=True), probe("classical-only", ok=False))
    assert "CLASSICAL_FALLBACK_NOT_PRESERVED" in baseline_verdicts(run, None)[0]


def test_start_failures_are_split_by_phase() -> None:
    assert baseline_verdicts(failed("check", "missing_include"), None)[0] == ["CONFIG_VALIDATION_ERROR"]
    assert baseline_verdicts(failed("precheck", "unrendered_template"), None)[0] == [
        "CONFIG_VALIDATION_ERROR"
    ]
    assert baseline_verdicts(failed("start", "unix_socket_runtime_dir"), None)[0] == ["CONFIG_START_FAILED"]
    assert baseline_verdicts(failed("environment", "unclassified"), None)[0] == ["TEST_ENVIRONMENT_ERROR"]


def test_library_limitation_is_reported_as_an_image_limitation() -> None:
    v, d = baseline_verdicts(failed("check", "tls_library_limitation"), {"capable": False, "evidence": "e"})
    assert v == ["CONFIG_VALIDATION_ERROR", "IMAGE_CAPABILITY_MISSING"] and d["capability_evidence"] == "e"
    assert baseline_verdicts(failed("check", "tls_library_limitation"), {"capable": True})[0] == [
        "CONFIG_VALIDATION_ERROR"
    ]


def test_hybrid_removal_detected_only_when_there_was_hybrid() -> None:
    m = MUTATIONS["hybrid-removal"]
    base = started(*HYBRID)
    lost = started(probe("pq-only", ok=False), probe("browser-like"), probe("classical-only"))
    assert mutation_verdict(m, base, lost, True, "")["verdict"] == "MUTATION_DETECTED"
    assert mutation_verdict(m, base, base, True, "")["verdict"] == "MUTATION_NOT_DETECTED"
    no_pq = started(*CLASSICAL)
    assert mutation_verdict(m, no_pq, no_pq, True, "")["verdict"] == "MUTATION_INVALID"
    assert mutation_verdict(m, failed("check", "x"), None, True, "")["verdict"] == "BASELINE_NOT_STARTABLE"
    assert mutation_verdict(m, base, None, False, "nothing to remove")["verdict"] == "MUTATION_INVALID"


def test_config_breaking_mutations_are_detected_when_rejected() -> None:
    m = MUTATIONS["unsupported-directive"]
    base = started(*HYBRID)
    assert (
        mutation_verdict(m, base, failed("check", "unknown_directive"), True, "")["verdict"]
        == "MUTATION_DETECTED"
    )
    assert mutation_verdict(m, base, base, True, "")["verdict"] == "MUTATION_NOT_DETECTED"


def test_non_breaking_mutation_that_fails_to_start_is_invalid_not_detected() -> None:
    m = MUTATIONS["hybrid-removal"]
    out = mutation_verdict(m, started(*HYBRID), failed("check", "unknown_directive"), True, "")
    assert out["verdict"] == "MUTATION_INVALID"


def test_fallback_not_tested_without_a_classical_only_profile() -> None:
    run = started(probe("browser-like", group="X25519MLKEM768", hybrid=True), probe("tls12-only"))
    v, d = baseline_verdicts(run, {"capable": True})
    assert v == ["PQ_HYBRID_NEGOTIATED", "CLASSICAL_FALLBACK_NOT_TESTED"]
    assert "no classical-only profile" in d["classical_fallback_reason"]


def test_fallback_not_tested_when_the_client_never_reached_the_gateway() -> None:
    unreachable = ProbeOutcome("classical-only", False, None, connected=False)
    v, d = baseline_verdicts(started(*HYBRID[:2], unreachable), {"capable": True})
    assert v[-1] == "CLASSICAL_FALLBACK_NOT_TESTED" and "never reached" in d["classical_fallback_reason"]


def test_a_refused_classical_handshake_is_not_preserved_not_untested() -> None:
    refused = ProbeOutcome("classical-only", False, None, alert=40, connected=True)
    reset = ProbeOutcome("classical-only", False, None, connected=True)
    assert baseline_verdicts(started(*HYBRID[:2], refused), None)[0][-1] == "CLASSICAL_FALLBACK_NOT_PRESERVED"
    assert baseline_verdicts(started(*HYBRID[:2], reset), None)[0][-1] == "CLASSICAL_FALLBACK_NOT_PRESERVED"


def test_a_shadowed_mutation_with_no_effect_is_invalid_not_a_miss() -> None:
    m = MUTATIONS["hybrid-removal"]
    base = started(*HYBRID)
    out = mutation_verdict(m, base, base, True, "", "ssl_conf_command Groups overrides it")
    assert out["verdict"] == "MUTATION_INVALID" and out["shadowed"] and "shadowed" in out["reason"]
    assert mutation_verdict(m, base, base, True, "", None)["verdict"] == "MUTATION_NOT_DETECTED"


def test_origin_leg_verdicts_come_from_the_origin_log_not_the_config() -> None:
    run = started(*HYBRID)
    run.origin_leg = {
        "enabled": True,
        "origin_started": True,
        "origin_group": "X25519",
        "client_hybrid": True,
        "split": True,
        "reason": "origin log reported TLSv1.3 X25519",
    }
    v, d = baseline_verdicts(run, {"capable": True})
    assert "ORIGIN_LEG_NOT_HYBRID" in v and "CLIENT_HYBRID_ORIGIN_NOT_HYBRID" in v
    assert "ORIGIN_LEG_HYBRID" not in v
    assert d["origin_group"] == "X25519"


def test_a_missing_origin_group_is_not_observed() -> None:
    run = started(*HYBRID)
    run.origin_leg = {"enabled": True, "origin_started": True, "origin_group": None, "split": False}
    v, _ = baseline_verdicts(run, {"capable": True})
    assert "ORIGIN_LEG_NOT_OBSERVED" in v
    assert "ORIGIN_LEG_NOT_HYBRID" not in v


def test_origin_start_failure_is_named_even_when_the_run_did_not_start() -> None:
    run = failed("check", "missing_certificate")
    run.origin_leg = {"enabled": True, "origin_started": False, "reason": "origin did not start"}
    v, _ = baseline_verdicts(run, None)
    assert v[0] == "CONFIG_VALIDATION_ERROR"
    assert "ORIGIN_START_FAILED" in v


def test_a_shadowed_mutation_that_was_detected_anyway_stays_detected() -> None:
    m = MUTATIONS["hybrid-removal"]
    base = started(*HYBRID)
    lost = started(probe("pq-only", ok=False), probe("browser-like"), probe("classical-only"))
    out = mutation_verdict(m, base, lost, True, "", "something overrides it")
    assert out["verdict"] == "MUTATION_DETECTED" and out["shadow_note"] == "something overrides it"
