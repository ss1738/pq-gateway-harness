"""Each group the images can serve, served alone by real nginx and HAProxy, judged by each policy.

One run covers 4 groups x 2 gateways. Every expectation below was first measured (see
docs/known-issues.md section 7) and is asserted here so a change in either image shows up.
"""

import json
from pathlib import Path
from typing import Any

import pytest

from pq_gateway_harness.cli.main import main
from pq_gateway_harness.config.project import DEFAULT_CLIENT_IMAGE
from pq_gateway_harness.orchestrate import RunOptions, execute_run
from tests.integration.conftest import ROOT

NGINX = (ROOT / "configs/synthetic/nginx/nginx-hybrid-explicit.conf").read_text()
HAPROXY = (ROOT / "configs/synthetic/haproxy/haproxy-hybrid-explicit.cfg").read_text()
NGINX_LIST = "X25519:prime256v1:secp384r1"  # the synthetic config's own list, replaced below
HAPROXY_LIST = "X25519MLKEM768:X25519:P-256:P-384"

GROUPS = {
    "x25519mlkem768": "X25519MLKEM768",
    "secp256r1mlkem768": "SecP256r1MLKEM768",
    "secp384r1mlkem1024": "SecP384r1MLKEM1024",
    "mlkem1024": "MLKEM1024",
}
# group served alone -> (web-default, fips-hybrid, cnsa-kex, cnsa-kex-allow-hybrid)
EXPECTED = {
    "x25519mlkem768": ("MATCHES", "DOES_NOT_MATCH", "DOES_NOT_MATCH", "DOES_NOT_MATCH"),
    "secp256r1mlkem768": ("DOES_NOT_MATCH", "MATCHES", "DOES_NOT_MATCH", "DOES_NOT_MATCH"),
    "secp384r1mlkem1024": ("DOES_NOT_MATCH", "MATCHES", "DOES_NOT_MATCH", "MATCHES"),
    "mlkem1024": ("DOES_NOT_MATCH", "DOES_NOT_MATCH", "MATCHES", "MATCHES"),
}
PROFILES = ["kex-" + k for k in GROUPS]


@pytest.fixture(scope="module")
def policy_run(tmp_path_factory: pytest.TempPathFactory) -> dict[str, Any]:
    tmp = tmp_path_factory.mktemp("policies")
    cfg = tmp / "cfg"
    cfg.mkdir()
    for key, group in GROUPS.items():
        assert "ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1:secp384r1" in NGINX
        (cfg / f"nginx-only-{key}.conf").write_text(
            NGINX.replace("X25519MLKEM768:X25519:prime256v1:secp384r1", group)
        )
        assert HAPROXY_LIST in HAPROXY
        (cfg / f"haproxy-only-{key}.cfg").write_text(HAPROXY.replace(HAPROXY_LIST, group))
    draft = NGINX.replace("X25519MLKEM768:X25519:prime256v1:secp384r1", "X25519Kyber768Draft00:X25519")
    (cfg / "nginx-draft-first.conf").write_text(draft)
    run_dir = execute_run(
        RunOptions(
            inputs=[cfg], images=["nginx:1.29", "haproxy:3.2"], output_dir=tmp / "out",
            client_image=DEFAULT_CLIENT_IMAGE, profiles=PROFILES,
            policies=["web-default", "fips-hybrid", "cnsa-kex", "cnsa-kex-allow-hybrid"],
        )
    )  # fmt: skip
    doc: dict[str, Any] = json.loads((run_dir / "manifest.json").read_text())
    doc["_dir"] = str(run_dir)
    doc["_policies"] = json.loads((run_dir / "policies.json").read_text())
    return doc


def by_name(doc: dict[str, Any]) -> dict[str, dict[str, Any]]:
    names = {c["id"]: Path(c["path"]).name for c in doc["configs"]}
    return {names[r["config_id"]]: r for r in doc["results"]}


def test_policy_profiles_were_added_to_the_matrix_and_recorded(policy_run: dict[str, Any]) -> None:
    assert policy_run["policies"]["profiles_added"] == ["browser-like", "fips-hybrid-offer", "cnsa-kex-offer"]
    assert policy_run["schema_version"] == "1.5"


@pytest.mark.parametrize("gateway", ["nginx", "haproxy"])
@pytest.mark.parametrize("key", list(GROUPS))
def test_each_group_is_offered_verified_and_served_alone(
    policy_run: dict[str, Any], gateway: str, key: str
) -> None:
    ext = "conf" if gateway == "nginx" else "cfg"
    r = by_name(policy_run)[f"{gateway}-only-{key}.{ext}"]
    handshakes = {p["profile"]: p for p in r["baseline"]["profiles"]}
    for kex in PROFILES:
        p = handshakes[kex]
        assert p["offer_verified"] is True, (kex, p["client_offered_groups"])  # the ClientHello carried it
        if kex == f"kex-{key}":
            assert p["handshake_ok"] and p["negotiated_group"] == GROUPS[key]
            assert p["server_hello_group"] == GROUPS[key]
        else:
            assert not p["handshake_ok"], f"{gateway} served {GROUPS[key]} but also completed with {kex}"


@pytest.mark.parametrize("gateway", ["nginx", "haproxy"])
@pytest.mark.parametrize("key", list(GROUPS))
def test_policy_states_for_each_group_served_alone(
    policy_run: dict[str, Any], gateway: str, key: str
) -> None:
    ext = "conf" if gateway == "nginx" else "cfg"
    r = by_name(policy_run)[f"{gateway}-only-{key}.{ext}"]
    got = tuple(e["state"] for e in r["policy"]["evaluations"])
    assert got == EXPECTED[key], r["policy"]["evaluations"]


def test_a_768_only_result_fails_cnsa_kex_and_says_so(policy_run: dict[str, Any]) -> None:
    for gateway, ext in (("nginx", "conf"), ("haproxy", "cfg")):
        r = by_name(policy_run)[f"{gateway}-only-x25519mlkem768.{ext}"]
        cnsa = next(e for e in r["policy"]["evaluations"] if e["policy"] == "cnsa-kex")
        assert cnsa["state"] == "DOES_NOT_MATCH"
        assert "negotiated X25519MLKEM768" in cnsa["reason"] and "got ML-KEM-768" in cnsa["reason"]


def test_a_config_that_prefers_the_obsolete_group_is_flagged_whether_or_not_it_starts(
    policy_run: dict[str, Any],
) -> None:
    r = by_name(policy_run)["nginx-draft-first.conf"]
    flag = r["policy"]["obsolete_groups"]["configured"]
    assert [(f["group"], f["codepoint"], f["position"]) for f in flag] == [
        ("X25519Kyber768Draft00", "0x6399", "first")
    ]
    assert {e["state"] for e in r["policy"]["evaluations"]} <= {"NOT_EVALUATED", "DOES_NOT_MATCH"}


def test_policies_json_and_verify_agree_with_the_manifest(policy_run: dict[str, Any], tmp_path: Path) -> None:
    run_dir = Path(policy_run["_dir"])
    assert main(["verify", str(run_dir)]) == 0
    cells = policy_run["_policies"]["cells"]
    assert len(cells) == 4 * len(policy_run["results"])
    text = (run_dir / "summary.md").read_text()
    assert "## Policy results" in text
    assert "observed handshake matches the key-exchange parameters of web-default" in text
    assert "compliant" not in text.lower() and "certified" not in text.lower()


@pytest.mark.parametrize("gateway", ["nginx", "haproxy"])
def test_strict_cnsa_kex_rejects_hybrid_and_the_allow_hybrid_policy_reports_the_kind(
    policy_run: dict[str, Any], gateway: str
) -> None:
    ext = "conf" if gateway == "nginx" else "cfg"
    seen = {}
    for key in ("secp384r1mlkem1024", "mlkem1024"):
        r = by_name(policy_run)[f"{gateway}-only-{key}.{ext}"]
        ev = {e["policy"]: e for e in r["policy"]["evaluations"]}
        allow = ev["cnsa-kex-allow-hybrid"]
        assert allow["state"] == "MATCHES"
        seen[key] = allow["observations"][0]["key_exchange"]
        assert ev["cnsa-kex"]["state"] == ("MATCHES" if key == "mlkem1024" else "DOES_NOT_MATCH")
    assert seen == {"secp384r1mlkem1024": "hybrid P-384 + ML-KEM-1024", "mlkem1024": "pure ML-KEM-1024"}
    hybrid_only = by_name(policy_run)[f"{gateway}-only-secp384r1mlkem1024.{ext}"]
    strict = next(e for e in hybrid_only["policy"]["evaluations"] if e["policy"] == "cnsa-kex")
    assert (
        "hybrid P-384 + ML-KEM-1024" in strict["reason"]
        and "not in a form this policy accepts" in strict["reason"]
    )


def test_the_policy_report_counts_the_kinds_seen(policy_run: dict[str, Any]) -> None:
    allow = next(p for p in policy_run["_policies"]["policies"] if p["id"] == "cnsa-kex-allow-hybrid")
    assert allow["kinds_seen"]["pure ML-KEM-1024"] == 2
    assert allow["kinds_seen"]["hybrid P-384 + ML-KEM-1024"] == 2
    assert "hybrid X25519 + ML-KEM-768" in allow["kinds_seen"]  # the 768 results are named too
    strict = next(p for p in policy_run["_policies"]["policies"] if p["id"] == "cnsa-kex")
    assert strict["version"] == 2 and strict["accept_groups"] == ["MLKEM1024"]


# ---- the policy gate against real gateways ------------------------------------------------


def _gate_run(tmp: Path, name: str, text: str, *extra: str) -> tuple[int, Path]:
    cfg = tmp / name
    cfg.mkdir()
    (cfg / "app.conf").write_text(text)  # same file name in every run, so runs are matched by name
    out = tmp / f"out-{name}"
    code = main(
        ["run", str(cfg), "--image", "nginx:1.29", "--policy", "web-default", "--output", str(out), *extra]
    )
    return code, next(out.iterdir())


def test_a_config_that_stops_matching_web_default_fails_the_baseline_gate_and_diff(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    gate = "policy:web-default:does-not-match"
    code, good = _gate_run(tmp_path, "good", NGINX, "--fail-on", gate)
    assert code == 0, "a config that matches must not trip the gate"
    # The same config with the hybrid group gone: it still starts and still handshakes, classically.
    broken_text = NGINX.replace("X25519MLKEM768:X25519:prime256v1:secp384r1", "X25519:prime256v1:secp384r1")
    capsys.readouterr()
    code, bad = _gate_run(tmp_path, "bad", broken_text, "--baseline", str(good))
    err_out = capsys.readouterr()
    assert code == 1  # baseline regression alone is enough
    assert "policy web-default: the observed handshake matched before and now does not" in err_out.out
    assert "exiting 1: regressions against the baseline" in err_out.err
    code, _ = _gate_run(tmp_path, "bad-fail-on", broken_text, "--fail-on", gate)
    assert code == 1 and "web-default DOES_NOT_MATCH" in capsys.readouterr().err
    assert main(["diff", str(good), str(bad)]) == 1
    assert "[POLICY REGRESSION]" in capsys.readouterr().out
    assert main(["diff", str(bad), str(good)]) == 0  # recovering is not a regression


def test_a_gate_on_a_policy_that_is_not_selected_is_refused_before_any_container_starts(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    cfg = tmp_path / "c"
    cfg.mkdir()
    (cfg / "app.conf").write_text(NGINX)
    code = main(["run", str(cfg), "--image", "nginx:1.29", "--fail-on", "policy:cnsa-kex:does-not-match",
                 "--output", str(tmp_path / "o")])  # fmt: skip
    assert code == 2 and "add --policy cnsa-kex" in capsys.readouterr().err
    assert not (tmp_path / "o").exists()
