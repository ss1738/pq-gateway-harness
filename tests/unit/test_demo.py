import copy
import json
from pathlib import Path
from typing import Any

from pq_gateway_harness.demo import evaluate, load_lock
from pq_gateway_harness.orchestrate import _short_ref
from pq_gateway_harness.policies.evaluate import evaluate_result
from pq_gateway_harness.policies.spec import load_policies


def p(name: str, group: str | None, hybrid: bool = False, alert: int | None = None) -> dict[str, Any]:
    ok = group is not None
    return {
        "profile": name,
        "handshake_ok": ok,
        "tls_version": "TLSv1.3" if ok else None,
        "negotiated_group": group,
        "hybrid_used": hybrid,
        "alert": alert,
        "offer_verified": True,
    }


def tls12(group: str | None, alert: int | None = None) -> dict[str, Any]:
    d = p("tls12-only", group, alert=alert)
    d["tls_version"] = "TLSv1.2" if group else None
    return d


def raw_manifest(capable: bool = True) -> dict[str, Any]:
    base = [
        p("browser-like", "X25519MLKEM768", True),
        p("classical-only", "X25519"),
        p("pq-only", "X25519MLKEM768", True),
        tls12("X25519"),
    ]
    after = [
        p("browser-like", "X25519"),
        p("classical-only", "X25519"),
        p("pq-only", None, alert=40),
        tls12("X25519"),
    ]
    return {
        "client_image": {"openssl_version": "OpenSSL 3.5.10"},
        "images": [
            {
                "ref": "nginx@sha256:aa",
                "id": "sha256:img",
                "gateway_version": "1.29.8",
                "tls_library": {"name": "OpenSSL", "version": "3.5.5"},
                "pq_capability": {"capable": capable, "evidence": "probe said no"},
            }
        ],
        "configs": [{"id": "c", "content_id": "c", "path": "c.conf", "gateway": "nginx", "sha256": "0" * 64}],
        "results": [
            {
                "config_id": "c",
                "image_ref": "nginx@sha256:aa",
                "baseline": {"profiles": base, "start": {"started": True}, "verdicts": []},
                "mutations": [
                    {
                        "mutation": "hybrid-removal",
                        "verdict": "MUTATION_DETECTED",
                        "diff_path": "mutations/c.diff",
                        "profiles": after,
                    }
                ],
            }
        ],
    }


def manifest(capable: bool = True) -> dict[str, Any]:
    return with_policy(raw_manifest(capable))


def with_policy(m: dict[str, Any]) -> dict[str, Any]:
    for r in m["results"]:
        r["baseline"]["start"] = {"started": True}
        r["baseline"].setdefault("verdicts", [])
        r["policy"] = evaluate_result([load_policies()["web-default"]], r)
    return m


def test_the_demo_checks_the_web_default_policy_with_the_agreed_wording() -> None:
    m = manifest()
    ok = [c for c in evaluate(m, Path("/b")).checks if "key-exchange parameters of web-default" in c.name]
    assert len(ok) == 1 and ok[0].ok
    assert ok[0].name == "c: observed handshake matches the key-exchange parameters of web-default"
    m["results"][0]["baseline"]["profiles"][0] = p("browser-like", "X25519")
    m["results"][0]["policy"] = evaluate_result([load_policies()["web-default"]], m["results"][0])
    assert any("web-default" in c.name for c in evaluate(m, Path("/b")).failed)


def test_a_demo_manifest_without_policy_results_fails_the_policy_check() -> None:
    assert any("web-default" in c.name for c in evaluate(raw_manifest(), Path("/b")).failed)


def test_expected_behaviour_passes_every_check() -> None:
    report = evaluate(manifest(), Path("/b"))
    assert report.checks and not report.failed
    assert "all 12 checks passed" in report.text and "does not show" in report.text


def test_undetected_mutation_fails() -> None:
    m = manifest()
    m["results"][0]["mutations"][0]["verdict"] = "MUTATION_NOT_DETECTED"
    assert any("detected" in c.name for c in evaluate(m, Path("/b")).failed)


def test_browser_still_hybrid_after_mutation_fails() -> None:
    m = manifest()
    m["results"][0]["mutations"][0]["profiles"][0] = p("browser-like", "X25519MLKEM768", True)
    assert any("falls back" in c.name for c in evaluate(m, Path("/b")).failed)


def test_broken_classical_client_fails() -> None:
    m = copy.deepcopy(manifest())
    m["results"][0]["baseline"]["profiles"][1] = p("classical-only", None, alert=40)
    assert any("classical-only keeps" in c.name for c in evaluate(m, Path("/b")).failed)


def test_image_without_pq_is_stated_plainly_and_fails() -> None:
    report = evaluate(manifest(capable=False), Path("/b"))
    assert "CANNOT TEST" in report.text and "probe said no" in report.text
    assert len(report.failed) == 1


def test_lock_file_and_short_refs(tmp_path: Path) -> None:
    f = tmp_path / "images.lock.json"
    f.write_text(json.dumps({"_comment": "x", "nginx": "nginx@sha256:" + "a" * 64}))
    assert load_lock(f) == {"nginx": "nginx@sha256:" + "a" * 64}
    assert _short_ref("nginx@sha256:" + "ab" * 32) == "nginx-abababababab"
    assert _short_ref("nginx:1.29") == "nginx_1.29"


def test_repo_lock_file_pins_digests() -> None:
    lock = load_lock(Path(__file__).parents[2] / "images.lock.json")
    assert set(lock) == {"nginx", "haproxy"} and all("@sha256:" in v for v in lock.values())


def test_unverified_client_offer_fails_the_demo() -> None:
    m = manifest()
    m["results"][0]["baseline"]["profiles"][0]["offer_verified"] = False
    failed = evaluate(m, Path("/b")).failed
    assert [c.name for c in failed] == ["c: every client offer was verified in the ClientHello"]
    assert "browser-like" in failed[0].detail


def test_tls12_result_may_be_a_refusal_but_never_a_hybrid_handshake() -> None:
    refused = manifest()
    refused["results"][0]["baseline"]["profiles"][3] = tls12(None, alert=70)
    assert not any("tls12-only" in c.name for c in evaluate(refused, Path("/b")).failed)
    bogus = manifest()
    bogus["results"][0]["baseline"]["profiles"][3] = {**tls12("X25519MLKEM768"), "hybrid_used": True}
    assert any("tls12-only" in c.name for c in evaluate(bogus, Path("/b")).failed)


def test_demo_checks_that_hybrid_removal_coverage_ignores_configs_without_hybrid() -> None:
    m = manifest()
    m["results"][0]["baseline"]["start"] = {"started": True}
    assert any("coverage" in c.name and c.ok for c in evaluate(m, Path("/b")).checks)
    m["results"][0]["mutations"][0]["verdict"] = (
        "MUTATION_INVALID"  # now not applicable although hybrid was negotiated
    )
    assert any("coverage" in c.name for c in evaluate(m, Path("/b")).failed)


def test_the_demo_checks_that_the_mutation_flips_web_default_and_the_gate_flags_it() -> None:
    report = evaluate(manifest(), Path("/b"))
    flip = [c for c in report.checks if "flips web-default to DOES_NOT_MATCH" in c.name]
    assert len(flip) == 1 and flip[0].ok and "gate findings: 1" in flip[0].detail


def test_the_flip_check_fails_when_the_mutation_leaves_web_default_matching() -> None:
    m = manifest()
    m["results"][0]["mutations"][0]["profiles"][0] = p("browser-like", "X25519MLKEM768", True)
    assert any("flips web-default" in c.name for c in evaluate(m, Path("/b")).failed)


def test_the_dockerfile_dependabot_watches_is_the_one_the_harness_builds() -> None:
    from pathlib import Path

    from pq_gateway_harness.docker.client_image import CLIENT_DOCKERFILE

    on_disk = Path(__file__).resolve().parents[2] / "docker" / "client" / "Dockerfile"
    assert on_disk.read_text(encoding="utf-8") == CLIENT_DOCKERFILE
