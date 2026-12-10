"""Policy evaluation: observed baseline handshakes only, narrow wording, no compliance language."""

import json
from pathlib import Path
from typing import Any

import pytest

from pq_gateway_harness.clients.profiles import builtin_profiles
from pq_gateway_harness.gateways.registry import get_gateway
from pq_gateway_harness.policies.evaluate import (
    evaluate_policy,
    evaluate_result,
    is_obsolete_group,
    mlkem_parameter_set,
    observed_obsolete,
)
from pq_gateway_harness.policies.obsolete import find_obsolete_in_config
from pq_gateway_harness.policies.spec import Policy, PolicyError, load_policies, parse_policy
from pq_gateway_harness.reporting.policies import (
    compute_policy_report,
    render_markdown_policies,
    render_terminal_policies,
)
from pq_gateway_harness.reporting.verify import verify_bundle
from pq_gateway_harness.results.schema import validate_manifest, validate_policies

POLICIES = load_policies()


def hs(
    profile: str, group: str | None, *, ok: bool = True, verified: Any = True, alert: int | None = None
) -> dict:
    return {
        "profile": profile,
        "handshake_ok": ok and group is not None,
        "negotiated_group": group if ok else None,
        "server_hello_group": group if ok else None,
        "tls_version": "TLSv1.3",
        "offer_verified": verified,
        "alert": alert,
    }


def record(*profiles: dict, started: bool = True) -> dict:
    return {
        "config_id": "c",
        "image_ref": "nginx:1.29",
        "baseline": {"start": {"started": started}, "profiles": list(profiles), "verdicts": []},
        "mutations": [],
    }


def state(policy: str, *profiles: dict, started: bool = True) -> dict:
    return evaluate_policy(POLICIES[policy], record(*profiles, started=started))


# ---- the shipped policies -----------------------------------------------------------------


def test_the_three_named_policies_ship_with_the_documented_parameters() -> None:
    assert set(POLICIES) == {"web-default", "fips-hybrid", "cnsa-kex", "cnsa-kex-allow-hybrid"}
    assert POLICIES["web-default"].profiles == ("browser-like",)
    assert POLICIES["web-default"].accept_groups == ("X25519MLKEM768",)
    assert set(POLICIES["fips-hybrid"].accept_groups) == {"SecP256r1MLKEM768", "SecP384r1MLKEM1024"}
    assert POLICIES["cnsa-kex"].accept_groups == ("MLKEM1024",)  # strict: pure ML-KEM-1024 only
    assert set(POLICIES["cnsa-kex-allow-hybrid"].accept_groups) == {"MLKEM1024", "SecP384r1MLKEM1024"}
    assert POLICIES["cnsa-kex"].version == 2 and POLICIES["cnsa-kex-allow-hybrid"].version == 1
    assert POLICIES["cnsa-kex"].profiles == POLICIES["cnsa-kex-allow-hybrid"].profiles


def test_every_policy_points_at_a_real_client_profile() -> None:
    known = builtin_profiles()
    for p in POLICIES.values():
        assert all(name in known for name in p.profiles), p.id


def test_one_group_profiles_offer_exactly_their_group_with_a_key_share() -> None:
    known = builtin_profiles()
    for gid, group in [
        ("kex-x25519mlkem768", "X25519MLKEM768"),
        ("kex-secp256r1mlkem768", "SecP256r1MLKEM768"),
        ("kex-secp384r1mlkem1024", "SecP384r1MLKEM1024"),
        ("kex-mlkem1024", "MLKEM1024"),
    ]:
        p = known[gid]
        assert p.groups == (group,) and p.key_shares == (group,)
        assert p.argv()[p.argv().index("-groups") + 1] == f"*{group}"


# ---- evaluation ---------------------------------------------------------------------------


def test_web_default_matches_x25519mlkem768_and_not_a_classical_fallback() -> None:
    assert state("web-default", hs("browser-like", "X25519MLKEM768"))["state"] == "MATCHES"
    e = state("web-default", hs("browser-like", "X25519"))
    assert e["state"] == "DOES_NOT_MATCH" and "no ML-KEM group was negotiated" in e["reason"]


def test_cnsa_kex_fails_a_768_only_result() -> None:
    for group in ("X25519MLKEM768", "SecP256r1MLKEM768"):
        e = state("cnsa-kex", hs("cnsa-kex-offer", group))
        assert e["state"] == "DOES_NOT_MATCH"
        assert "needs ML-KEM-1024, got ML-KEM-768" in e["reason"]


def test_cnsa_kex_is_strict_and_matches_only_pure_mlkem1024() -> None:
    assert state("cnsa-kex", hs("cnsa-kex-offer", "MLKEM1024"))["state"] == "MATCHES"
    e = state("cnsa-kex", hs("cnsa-kex-offer", "SecP384r1MLKEM1024"))
    assert e["state"] == "DOES_NOT_MATCH"
    assert "(hybrid P-384 + ML-KEM-1024)" in e["reason"]
    assert "ML-KEM-1024 was used, but not in a form this policy accepts" in e["reason"]


def test_cnsa_kex_allow_hybrid_accepts_both_1024_forms_and_still_fails_768() -> None:
    for group in ("MLKEM1024", "SecP384r1MLKEM1024"):
        assert state("cnsa-kex-allow-hybrid", hs("cnsa-kex-offer", group))["state"] == "MATCHES"
    for group in ("X25519MLKEM768", "SecP256r1MLKEM768"):
        e = state("cnsa-kex-allow-hybrid", hs("cnsa-kex-offer", group))
        assert e["state"] == "DOES_NOT_MATCH" and "got ML-KEM-768" in e["reason"]


def test_fips_hybrid_matches_either_nist_curve_group_and_rejects_the_x25519_hybrid() -> None:
    for group in ("SecP256r1MLKEM768", "SecP384r1MLKEM1024"):
        assert state("fips-hybrid", hs("fips-hybrid-offer", group))["state"] == "MATCHES"
    assert state("fips-hybrid", hs("fips-hybrid-offer", "X25519MLKEM768"))["state"] == "DOES_NOT_MATCH"


def test_a_failed_handshake_does_not_match_and_says_why() -> None:
    e = state("web-default", hs("browser-like", None, ok=False, alert=40))
    assert e["state"] == "DOES_NOT_MATCH" and "alert 40" in e["reason"]


def test_not_evaluated_is_distinct_from_does_not_match() -> None:
    e = state("web-default", hs("browser-like", "X25519MLKEM768"), started=False)
    assert (e["state"], e["not_evaluated_reason"]) == ("NOT_EVALUATED", "BASELINE_NOT_STARTED")
    e = state("web-default", hs("pq-only", "X25519MLKEM768"))  # the policy's profile was not run
    assert (e["state"], e["not_evaluated_reason"]) == ("NOT_EVALUATED", "PROFILE_NOT_RUN")
    e = state("web-default", hs("browser-like", "X25519MLKEM768", verified=None))
    assert (e["state"], e["not_evaluated_reason"]) == ("NOT_EVALUATED", "OFFER_NOT_VERIFIED")
    e = state("web-default", hs("browser-like", "X25519MLKEM768", verified=False))
    assert e["state"] == "NOT_EVALUATED"  # an unverified offer is never trusted as a match


def test_policies_read_only_the_baseline() -> None:
    r = record(hs("browser-like", "X25519"))
    r["mutations"] = [
        {"mutation": "x", "verdict": "MUTATION_DETECTED", "profiles": [hs("browser-like", "X25519MLKEM768")]}
    ]
    assert evaluate_policy(POLICIES["web-default"], r)["state"] == "DOES_NOT_MATCH"


def test_mlkem_parameter_set() -> None:
    assert [mlkem_parameter_set(g) for g in ("X25519MLKEM768", "MLKEM1024", "SecP384r1MLKEM1024", "X25519", None)] == [
        768, 1024, 1024, None, None,
    ]  # fmt: skip


# ---- obsolete draft groups ----------------------------------------------------------------


def test_obsolete_group_names() -> None:
    assert is_obsolete_group("X25519Kyber768Draft00") and is_obsolete_group("secp256r1kyber768draft00")
    assert not is_obsolete_group("X25519MLKEM768") and not is_obsolete_group(None)


def test_a_config_that_prefers_the_obsolete_group_is_flagged_for_both_gateways() -> None:
    nginx = "http {\n    ssl_ecdh_curve X25519Kyber768Draft00:X25519MLKEM768:X25519;\n}\n"
    f = find_obsolete_in_config(get_gateway("nginx"), nginx)
    assert [(x["group"], x["codepoint"], x["position"], x["line"]) for x in f] == [
        ("X25519Kyber768Draft00", "0x6399", "first", 2)
    ]
    haproxy = "global\n    ssl-default-bind-curves X25519MLKEM768:X25519Kyber768Draft00\n"
    h = find_obsolete_in_config(get_gateway("haproxy"), haproxy)
    assert [(x["position"], x["line"]) for x in h] == [("later", 2)]  # listed, not preferred


def test_commented_and_modern_configs_are_not_flagged() -> None:
    text = "# ssl_ecdh_curve X25519Kyber768Draft00;\nssl_ecdh_curve X25519MLKEM768:X25519;\n"
    assert find_obsolete_in_config(get_gateway("nginx"), text) == []


def test_an_obsolete_group_in_a_handshake_is_flagged() -> None:
    """Constructed outcome: OpenSSL 3.5 cannot negotiate it, so no live handshake produces this."""
    r = record(hs("browser-like", "X25519Kyber768Draft00"))
    assert observed_obsolete(r) == [
        {"profile": "browser-like", "field": "negotiated_group", "group": "X25519Kyber768Draft00"},
        {"profile": "browser-like", "field": "server_hello_group", "group": "X25519Kyber768Draft00"},
    ]
    assert observed_obsolete(record(hs("browser-like", "X25519MLKEM768"))) == []


# ---- policy files -------------------------------------------------------------------------

GOOD = {
    "schema_version": 1, "id": "mine", "version": 1, "description": "d",
    "profiles": ["browser-like"], "accept_groups": ["X25519MLKEM768"],
}  # fmt: skip


def test_a_valid_policy_parses() -> None:
    assert parse_policy(GOOD).id == "mine"


@pytest.mark.parametrize(
    "change",
    [
        {"unexpected": 1},
        {"schema_version": 2},
        {"id": "Bad_Id"},
        {"version": 0},
        {"description": " "},
        {"profiles": []},
        {"accept_groups": ["X25519MLKEM768", "X25519MLKEM768"]},
        {"accept_groups": ["X25519Kyber768Draft00"]},
    ],
)
def test_an_invalid_policy_is_rejected(change: dict) -> None:
    with pytest.raises(PolicyError):
        parse_policy({**GOOD, **change})


def test_a_user_policy_cannot_reuse_a_built_in_id(tmp_path: Path) -> None:
    import yaml

    (tmp_path / "x.yaml").write_text(yaml.safe_dump({**GOOD, "id": "web-default"}))
    with pytest.raises(PolicyError, match="already defined"):
        load_policies([tmp_path])


# ---- wording, report, schema, verify ------------------------------------------------------


def manifest_with_policies() -> dict[str, Any]:
    m: dict[str, Any] = json.loads(
        (Path(__file__).parents[1] / "fixtures" / "manifest_example.json").read_text()
    )
    m["schema_version"] = "1.3"
    pols = [POLICIES["web-default"], POLICIES["cnsa-kex"]]
    m["policies"] = {"file": "policies.json", "definitions": [p.to_dict() for p in pols]}
    template = next(r["baseline"]["profiles"][0] for r in m["results"] if r["baseline"]["profiles"])
    for i, r in enumerate(m["results"]):  # a full schema-valid handshake record is the template
        r["baseline"]["profiles"] = [
            {**template, **hs("browser-like", "X25519MLKEM768" if i % 2 == 0 else "X25519")},
            {**template, **hs("cnsa-kex-offer", "X25519MLKEM768")},
        ]
        r["baseline"]["start"]["started"] = True
        cfg = ["X25519Kyber768Draft00"] if i == 0 else []
        r["policy"] = evaluate_result(pols, r, [{"group": g, "codepoint": "0x6399", "position": "first", "line": 1,
                                                 "directive": "group list", "text": "x"} for g in cfg])  # fmt: skip
    m["policies"].update(label="x", totals=compute_policy_report(m)["totals"])
    return m


def test_the_report_validates_and_uses_the_agreed_wording() -> None:
    report = compute_policy_report(manifest_with_policies())
    validate_policies(report)
    statements = {c["statement"] for c in report["cells"]}
    assert "observed handshake matches the key-exchange parameters of web-default" in statements
    assert "observed handshake does not match the key-exchange parameters of cnsa-kex" in statements


def test_no_output_says_compliant_or_certified() -> None:
    report = compute_policy_report(manifest_with_policies())
    text = " ".join(
        [json.dumps(report), render_terminal_policies(report), "\n".join(render_markdown_policies(report))]
    ).lower()
    for banned in ("compliant", "compliance", "certified", "certification", "approved", "passes", "passed"):
        assert banned not in text, banned
    assert "not an assessment against any standard" in text


def test_the_obsolete_flag_reaches_the_report() -> None:
    report = compute_policy_report(manifest_with_policies())
    assert report["totals"]["obsolete_group_flags"] == 1
    assert "prefers X25519Kyber768Draft00 (0x6399)" in render_terminal_policies(report)


def test_the_manifest_schema_accepts_schema_1_3_with_policies() -> None:
    validate_manifest(manifest_with_policies())


def test_a_manifest_without_policies_still_loads_and_reports_nothing() -> None:
    m = json.loads((Path(__file__).parents[1] / "fixtures" / "manifest_example.json").read_text())
    validate_manifest(m)
    assert compute_policy_report(m)["cells"] == []


def write_bundle(tmp: Path, m: dict[str, Any]) -> Path:
    for r in m["results"]:
        for mu in r["mutations"]:
            if mu.get("diff_path"):
                (tmp / mu["diff_path"]).parent.mkdir(parents=True, exist_ok=True)
                (tmp / mu["diff_path"]).write_text("d\n")
    (tmp / "manifest.json").write_text(json.dumps(m))
    (tmp / "policies.json").write_text(json.dumps(compute_policy_report(m)))
    return tmp


def test_verify_accepts_consistent_policy_results_and_catches_edits(tmp_path: Path) -> None:
    m = manifest_with_policies()
    run = write_bundle(tmp_path, m)
    assert verify_bundle(run).ok, verify_bundle(run).errors
    doc = json.loads((run / "policies.json").read_text())
    doc["cells"][0]["state"] = "DOES_NOT_MATCH" if doc["cells"][0]["state"] == "MATCHES" else "MATCHES"
    (run / "policies.json").write_text(json.dumps(doc))
    assert any("policies.json cells agree" in e for e in verify_bundle(run).errors)


def test_verify_catches_a_recorded_state_that_contradicts_the_handshake(tmp_path: Path) -> None:
    m = manifest_with_policies()
    m["results"][0]["policy"]["evaluations"][0]["state"] = "DOES_NOT_MATCH"  # browser-like did negotiate it
    run = write_bundle(tmp_path, m)
    assert any("follow from the observed handshakes" in e for e in verify_bundle(run).errors)


def test_verify_requires_the_file_when_the_manifest_lists_policies(tmp_path: Path) -> None:
    m = manifest_with_policies()
    run = write_bundle(tmp_path, m)
    (run / "policies.json").unlink()
    assert any("policies.json" in e for e in verify_bundle(run).errors)


def test_settings_accept_policy_keys(tmp_path: Path) -> None:
    from pq_gateway_harness.config.project import Settings

    f = tmp_path / ".pq-gateway-harness.yaml"
    f.write_text("policies: [web-default]\npolicy_dirs: [./p]\n")
    s = Settings.load(f)
    assert s.policies == ["web-default"] and s.policy_dirs == ["./p"]


def test_policy_dataclass_round_trips() -> None:
    p = Policy("a", 1, "d", ("browser-like",), ("X25519MLKEM768",))
    assert p.to_dict()["accept_groups"] == ["X25519MLKEM768"]


# ---- which kind of key exchange was seen ---------------------------------------------------


def test_the_kind_of_key_exchange_is_described_from_the_group_name() -> None:
    from pq_gateway_harness.policies.evaluate import describe_key_exchange

    assert describe_key_exchange("MLKEM1024") == "pure ML-KEM-1024"
    assert describe_key_exchange("SecP384r1MLKEM1024") == "hybrid P-384 + ML-KEM-1024"
    assert describe_key_exchange("SecP256r1MLKEM768") == "hybrid P-256 + ML-KEM-768"
    assert describe_key_exchange("X25519MLKEM768") == "hybrid X25519 + ML-KEM-768"
    assert describe_key_exchange("X25519") is None and describe_key_exchange(None) is None


def test_cnsa_kex_allow_hybrid_results_say_whether_pure_or_hybrid_ml_kem_1024_was_seen() -> None:
    pure = state("cnsa-kex-allow-hybrid", hs("cnsa-kex-offer", "MLKEM1024"))
    hybrid = state("cnsa-kex-allow-hybrid", hs("cnsa-kex-offer", "SecP384r1MLKEM1024"))
    assert pure["state"] == hybrid["state"] == "MATCHES"
    assert pure["reason"] == "cnsa-kex-offer negotiated MLKEM1024 (pure ML-KEM-1024)"
    assert hybrid["reason"] == "cnsa-kex-offer negotiated SecP384r1MLKEM1024 (hybrid P-384 + ML-KEM-1024)"
    assert hybrid["observations"][0]["key_exchange"] == "hybrid P-384 + ML-KEM-1024"
    no = state("cnsa-kex", hs("cnsa-kex-offer", "X25519MLKEM768"))
    assert "(hybrid X25519 + ML-KEM-768)" in no["reason"]  # a 768 result names what it was


def test_the_report_counts_kinds_per_policy_and_prints_them() -> None:
    m = manifest_with_policies()
    report = compute_policy_report(m)
    validate_policies(report)
    cnsa = next(p for p in report["policies"] if p["id"] == "cnsa-kex")
    assert cnsa["kinds_seen"] == {"hybrid X25519 + ML-KEM-768": len(m["results"])}
    assert "cnsa-kex saw: hybrid X25519 + ML-KEM-768" in render_terminal_policies(report)
    assert "Key-exchange kinds seen" in "\n".join(render_markdown_policies(report))
