"""Diagnosis tests. The gateway logs are real output captured from the official images."""

from pathlib import Path
from typing import Any

import pytest

from pq_gateway_harness.diagnostics import CATEGORIES, RESPONSIBILITIES, FailureContext, diagnose_failure
from pq_gateway_harness.diagnostics.model import CONFIDENCE_LEVELS
from pq_gateway_harness.diagnostics.probe import PathCheck
from pq_gateway_harness.docker.classify import classify_failure
from pq_gateway_harness.knowledge import load_knowledge

ROOT = Path(__file__).parents[2]
LOGS = ROOT / "tests" / "fixtures" / "gateway_logs"
KNOWLEDGE = load_knowledge()
NGINX_CONF = "/etc/nginx/nginx.conf"
HAPROXY_CFG = "/usr/local/etc/haproxy/haproxy.cfg"


class FakeProbe:
    """Stands in for Docker: `present` maps (image, path) -> exists; anything else is 'absent'."""

    def __init__(
        self, present: set[tuple[str, str]] | None = None, available: set[str] | None = None
    ) -> None:
        self.present = present or set()
        self.available = available or set()
        self.users: dict[str, bool] = {}
        self.digests: dict[str, list[str]] = {}

    def path(self, image: str, path: str) -> PathCheck:
        return PathCheck(
            image, path, (image, path) in self.present, ["docker", "run", image, "test", "-e", path], 0
        )

    def user_exists(self, image: str, user: str) -> bool | None:
        return self.users.get(user)

    def image_available(self, image: str) -> bool:
        return image in self.available

    def image_digests(self, image: str) -> list[str]:
        if image in self.digests:
            return self.digests[image]
        ref = next((i for i in KNOWLEDGE.images if i.ref == image), None)
        return [ref.digest or ""] if ref else []  # by default the local tag is the recorded image


def log(name: str) -> str:
    return (LOGS / name).read_text()


def config(gateway: str, name: str) -> str:
    return (ROOT / "configs" / "synthetic" / gateway / name).read_text()


def ctx(gateway: str, log_name: str, config_text: str, **over: Any) -> FailureContext:
    text = log(log_name)
    info = classify_failure(gateway, text)
    base: dict[str, Any] = {
        "key": "cfg.img.baseline", "gateway": gateway,
        "gateway_config_path": NGINX_CONF if gateway == "nginx" else HAPROXY_CFG,
        "image_ref": "nginx:1.29" if gateway == "nginx" else "haproxy:3.2", "image_digest": "sha256:abc",
        "gateway_version": "1.29.8" if gateway == "nginx" else "3.2.28-4a1fa39",
        "tls_library": {"name": "OpenSSL", "version": "3.5.5"}, "official_status": "official",
        "config_id": "cfg", "config_sha256": "0" * 64, "config_text": config_text,
        "config_bundle_path": "configs/cfg.conf", "phase": "check", "legacy_category": info.category,
        "legacy_summary": info.summary, "log_path": f"logs/{log_name}", "log_text": text,
        "capability": {"capable": True}, "knowledge": KNOWLEDGE, "probe": FakeProbe(),
    }  # fmt: skip
    base.update(over)
    return FailureContext(**base)


def test_vocabularies_match_the_spec() -> None:
    assert len(CATEGORIES) == 16 and "UNKNOWN_STARTUP_FAILURE" in CATEGORIES
    assert "ENVIRONMENT_LIMITATION" in RESPONSIBILITIES and CONFIDENCE_LEVELS == ("HIGH", "MEDIUM", "LOW")


# ---- nginx --------------------------------------------------------------------------------


def test_nginx_missing_include() -> None:
    d = diagnose_failure(
        ctx("nginx", "nginx-missing-include.check.log", config("nginx", "nginx-missing-include.conf"))
    )
    assert (d.category, d.responsibility, d.confidence) == ("MISSING_FILE", "CONFIG_ERROR", "HIGH")
    assert d.subject == "/etc/nginx/pqgh-extra/missing.conf"
    assert d.location and d.location["line"] == 8 and d.location["source"] == "gateway_error"
    assert d.location["directive"] == "include"
    assert any("absent in the target image" in v for v in d.verified)
    assert d.error_lines[0]["log_line"] == 1 and len(d.error_lines) == 1  # the duplicate line is collapsed


def test_nginx_missing_certificate_line_comes_from_a_unique_config_search() -> None:
    d = diagnose_failure(
        ctx("nginx", "nginx-missing-certificate.check.log", config("nginx", "nginx-missing-certificate.conf"))
    )
    assert (d.category, d.responsibility) == ("MISSING_CERTIFICATE_OR_KEY", "CONFIG_ERROR")
    assert d.subject == "/etc/pqgh/does-not-exist.crt"
    assert (
        d.location
        and d.location["source"] == "config_search"
        and d.location["directive"] == "ssl_certificate"
    )


def test_nginx_unknown_directive() -> None:
    d = diagnose_failure(
        ctx("nginx", "nginx-unknown-directive.check.log", config("nginx", "nginx-unknown-directive.conf"))
    )
    assert (d.category, d.responsibility, d.confidence) == ("UNKNOWN_DIRECTIVE", "CONFIG_ERROR", "HIGH")
    assert d.subject == "pqgh_not_a_real_directive" and d.location and d.location["line"] == 8
    assert "does not recognise" in d.explanation


def test_nginx_invalid_group_name_is_a_config_error_not_a_tls_limitation() -> None:
    d = diagnose_failure(
        ctx("nginx", "nginx-1.29-invalid-group.check.log", config("nginx", "nginx-hybrid-explicit.conf"))
    )
    assert (d.category, d.responsibility) == ("CONFIG_ERROR", "CONFIG_ERROR")
    assert d.subject == "X25519MLKEM_INVALID" and d.confidence == "MEDIUM"
    assert "not a recognised key-exchange group" in d.explanation


def test_the_same_invalid_name_on_an_old_image_is_still_a_config_error() -> None:
    old = {
        "gateway_version": "1.25.5",
        "tls_library": {"name": "OpenSSL", "version": "3.0.11"},
        "capability": {"capable": False},
    }
    d = diagnose_failure(
        ctx(
            "nginx",
            "nginx-1.25-invalid-group.check.log",
            config("nginx", "nginx-hybrid-explicit.conf"),
            **old,
        )
    )
    assert d.category == "CONFIG_ERROR"  # a typo is a typo whatever the image can do


def test_nginx_tls_library_capability_limitation() -> None:
    old = {
        "image_ref": "nginx:1.25", "gateway_version": "1.25.5", "tls_library": {"name": "OpenSSL", "version": "3.0.11"},
        "capability": {"capable": False, "evidence": "the image rejects the hybrid group"}, "capability_log": "logs/cap.log",
    }  # fmt: skip
    d = diagnose_failure(
        ctx("nginx", "nginx-1.25-mlkem.check.log", config("nginx", "nginx-hybrid-explicit.conf"), **old)
    )
    assert (d.category, d.responsibility, d.confidence) == (
        "TLS_LIBRARY_CAPABILITY_LIMITATION", "TLS_LIBRARY_CAPABILITY_LIMITATION", "HIGH"
    )  # fmt: skip
    assert d.subject == "X25519MLKEM768" and "OpenSSL 3.0.11" in d.explanation and "3.5" in d.explanation
    assert any(e["kind"] == "capability_probe" and e["capable"] is False for e in d.evidence)
    assert d.expected_in_official_image["status"] == "yes"


def test_tls_rejection_on_an_image_that_probed_capable_is_not_blamed_on_the_library() -> None:
    d = diagnose_failure(
        ctx("nginx", "nginx-1.25-mlkem.check.log", config("nginx", "nginx-hybrid-explicit.conf"))
    )
    assert d.category == "UNKNOWN_STARTUP_FAILURE" and d.confidence == "LOW"


# ---- HAProxy ------------------------------------------------------------------------------


def hp(log_name: str, text: str, **over: Any) -> FailureContext:
    return ctx("haproxy", log_name, text, **over)


def test_haproxy_missing_errorfile_debian_path_is_an_environment_limitation() -> None:
    """/etc/haproxy/errors is a Debian path; the official image lacks it too: not a divergence."""
    d = diagnose_failure(
        hp("haproxy-errorfile-debian.check.log", config("haproxy", "haproxy-errorfile-debian-path.cfg"))
    )
    assert (d.category, d.responsibility, d.confidence) == (
        "MISSING_ERRORFILE",
        "ENVIRONMENT_LIMITATION",
        "HIGH",
    )
    assert d.subject == "/etc/haproxy/errors/400.http"
    assert d.location and d.location["line"] == 10 and d.location["directive"] == "errorfile"
    assert d.expected_in_official_image["status"] == "yes"
    assert "path-portability" in d.explanation


def test_missing_errorfile_on_a_custom_image_is_a_packaging_divergence_when_the_official_image_has_it() -> (
    None
):
    path = "/usr/local/etc/haproxy/errors/400.http"
    text = log("haproxy-errorfile-debian.check.log").replace("/etc/haproxy/errors/400.http", path)
    probe = FakeProbe(present={("haproxy:3.2", path)}, available={"haproxy:3.2"})
    d = diagnose_failure(
        hp(
            "haproxy-errorfile-debian.check.log",
            config("haproxy", "haproxy-errorfile-standard.cfg"),
            image_ref="registry.example/combined:1",
            official_status="custom",
            probe=probe,
            log_text=text,
            legacy_category="missing_errorfile",
        )  # fmt: skip
    )
    assert (d.category, d.responsibility, d.confidence) == (
        "MISSING_ERRORFILE",
        "IMAGE_PACKAGING_DIVERGENCE",
        "HIGH",
    )
    assert (
        d.expected_in_official_image["status"] == "no" and "ships" in d.expected_in_official_image["detail"]
    )
    assert any(
        e.get("image") == "haproxy:3.2" and "exists" in e["claim"] for e in d.evidence
    )  # live comparison


def test_divergence_resting_on_a_recorded_measurement_is_only_medium() -> None:
    path = "/usr/local/etc/haproxy/errors/400.http"
    text = log("haproxy-errorfile-debian.check.log").replace("/etc/haproxy/errors/400.http", path)
    d = diagnose_failure(
        hp(
            "haproxy-errorfile-debian.check.log",
            config("haproxy", "haproxy-errorfile-standard.cfg"),
            image_ref="registry.example/combined:1",
            official_status="custom",
            log_text=text,
            legacy_category="missing_errorfile",
        )  # fmt: skip
    )
    assert d.responsibility == "IMAGE_PACKAGING_DIVERGENCE" and d.confidence == "MEDIUM"
    assert "recorded measurement" in d.confidence_reason
    assert any(e["kind"] == "recorded_measurement" for e in d.evidence)


def test_haproxy_missing_run_haproxy_is_an_environment_limitation() -> None:
    d = diagnose_failure(
        hp("haproxy-unix-socket.gateway.log", config("haproxy", "haproxy-unix-socket.cfg"), phase="start")
    )
    assert (d.category, d.responsibility, d.confidence) == (
        "MISSING_RUNTIME_DIRECTORY",
        "ENVIRONMENT_LIMITATION",
        "HIGH",
    )
    assert d.subject == "/run/haproxy" and "tmpfs" in d.suggested_action
    assert d.expected_in_official_image["status"] == "yes"
    assert d.location and d.location["line"] == 3


def test_haproxy_28_rejects_ssl_default_server_curves() -> None:
    text = config("haproxy", "haproxy-hybrid-explicit.cfg").replace(
        "global\n", "global\n    ssl-default-server-curves X25519:prime256v1\n", 1
    )
    d = diagnose_failure(
        hp(
            "haproxy-2.8-server-curves.check.log",
            text,
            image_ref="haproxy:2.8",
            gateway_version="2.8.33-21143c5",
        )
    )
    assert (d.category, d.responsibility, d.confidence) == ("UNKNOWN_DIRECTIVE", "CONFIG_ERROR", "HIGH")
    assert d.subject == "ssl-default-server-curves" and d.location and d.location["line"] == 3
    for fact in ("3.0.32", "3.2.28", "2.8.33", "ssl-default-bind-curves", "version-specific"):
        assert fact in d.explanation, fact
    assert "all curve" not in d.explanation.lower()  # never claims 2.8 lacks every curve directive
    assert d.expected_in_official_image["status"] == "yes"


# ---- knowledge layer ----------------------------------------------------------------------


def test_recorded_official_image_facts() -> None:
    k = KNOWLEDGE
    for v in ("2.8.33", "3.0.32", "3.2.28"):
        assert k.path_fact("haproxy", v, "/usr/local/etc/haproxy/errors/400.http") is True
        assert k.path_fact("haproxy", v, "/etc/haproxy/errors/400.http") is False
        assert k.path_fact("haproxy", v, "/run/haproxy") is False
        assert k.keyword_facts("haproxy", "ssl-default-bind-curves")["accepted"].count(v) == 1
    assert k.keyword_facts("haproxy", "ssl-default-server-curves") == {
        "accepted": ["3.0.32", "3.2.28"], "rejected": ["2.8.33"],
    }  # fmt: skip
    assert k.path_fact("haproxy", "3.2.28", "/never/measured") is None
    assert k.reference_for("haproxy", "3.2.28-4a1fa39").ref == "haproxy:3.2"
    assert k.reference_for("haproxy", "9.9.9") is None


# ---- confidence, fallback and other categories ---------------------------------------------


def test_confidence_is_decided_by_verification_not_plausibility() -> None:
    cfg = config("nginx", "nginx-missing-include.conf")
    verified = diagnose_failure(ctx("nginx", "nginx-missing-include.check.log", cfg))
    # no probe: the exact error is there but nothing in the image was checked, but the mount analysis still verifies
    unprobed = diagnose_failure(ctx("nginx", "nginx-missing-include.check.log", cfg, probe=None))
    assert verified.confidence == "HIGH" and unprobed.confidence in ("HIGH", "MEDIUM")
    covered = diagnose_failure(ctx("nginx", "nginx-missing-include.check.log", cfg, probe=None,
                                   mount_targets=["/etc/nginx/pqgh-extra"]))  # fmt: skip
    assert covered.confidence == "MEDIUM" and covered.verified == []


def test_probe_that_finds_the_file_makes_the_diagnosis_low_and_unknown() -> None:
    cfg = config("nginx", "nginx-missing-include.conf")
    probe = FakeProbe(present={("nginx:1.29", "/etc/nginx/pqgh-extra/missing.conf")})
    d = diagnose_failure(ctx("nginx", "nginx-missing-include.check.log", cfg, probe=probe))
    assert (d.responsibility, d.confidence) == ("UNKNOWN", "LOW") and "permission" in d.explanation


def test_unrecognised_failure_is_unknown_startup_failure_and_low() -> None:
    d = diagnose_failure(ctx("nginx", "nginx-missing-include.check.log", "events {}",
                             legacy_category="unclassified", legacy_summary="something odd"))  # fmt: skip
    assert (d.category, d.responsibility, d.confidence) == ("UNKNOWN_STARTUP_FAILURE", "UNKNOWN", "LOW")
    assert d.error_lines and d.suggested_action


def test_environment_and_template_and_precheck_failures() -> None:
    env = diagnose_failure(ctx("nginx", "nginx-missing-include.check.log", "x", phase="environment",
                               legacy_category="unclassified", legacy_summary="docker: Error"))  # fmt: skip
    assert (env.category, env.responsibility) == ("TEST_ENVIRONMENT_ERROR", "TEST_ENVIRONMENT_ERROR")
    tpl = diagnose_failure(ctx("nginx", "nginx-missing-include.check.log", "listen {{ port }};\n", phase="precheck",
                               legacy_category="unrendered_template",
                               legacy_summary="template placeholder '{{ port }}' found"))  # fmt: skip
    assert tpl.category == "INVALID_TEMPLATE_OR_UNRENDERED_VARIABLE" and tpl.responsibility == "CONFIG_ERROR"
    assert tpl.location and tpl.location["line"] == 1


def test_port_bind_duplicate_in_the_config_is_a_config_error_otherwise_environment() -> None:
    base = {"legacy_category": "bind_conflict", "legacy_summary": "Address already in use"}
    dup = diagnose_failure(
        ctx("nginx", "nginx-missing-include.check.log", "listen 8443 ssl;\nlisten 8443 ssl;\n", **base)
    )
    assert (
        dup.category == "PORT_BIND_FAILURE"
        and dup.responsibility == "CONFIG_ERROR"
        and dup.confidence == "HIGH"
    )
    other = diagnose_failure(ctx("nginx", "nginx-missing-include.check.log", "listen 8443 ssl;\n", **base))
    assert other.responsibility == "ENVIRONMENT_LIMITATION" and other.confidence == "MEDIUM"


def test_missing_runtime_user_is_verified_by_a_probe() -> None:
    probe = FakeProbe()
    probe.users["www-data"] = False
    text = 'nginx: [emerg] getpwnam("www-data") failed in /etc/nginx/nginx.conf:1\n'
    c = ctx("nginx", "nginx-missing-include.check.log", "user www-data;\n", log_text=text, probe=probe,
            legacy_category="missing_runtime_user", legacy_summary=text)  # fmt: skip
    d = diagnose_failure(c)
    assert (
        d.subject == "www-data"
        and d.confidence == "HIGH"
        and "does not exist in the target image" in d.verified[0]
    )


@pytest.mark.parametrize("name", sorted(p.name for p in LOGS.glob("*.log")))
def test_every_captured_failure_gets_a_classified_diagnosis_or_an_explicit_unknown(name: str) -> None:
    gateway = "haproxy" if name.startswith("haproxy") else "nginx"
    d = diagnose_failure(ctx(gateway, name, "# config\n"))
    assert (
        d.category in CATEGORIES
        and d.responsibility in RESPONSIBILITIES
        and d.confidence in CONFIDENCE_LEVELS
    )
    assert d.explanation and d.suggested_action and d.error_lines and d.confidence_reason
    assert d.evidence and d.evidence[0]["kind"] == "gateway_output"
    assert d.to_dict()["expected_in_official_image"]["status"] in ("yes", "no", "unknown", "not_applicable")


def test_custom_image_with_no_official_comparison_is_low_and_unknown_never_divergence() -> None:
    from pq_gateway_harness.knowledge import Knowledge

    empty = Knowledge({"schema_version": 1, "knowledge_version": 1, "measured_utc": "", "images": []})
    path = "/usr/local/etc/haproxy/errors/400.http"
    text = log("haproxy-errorfile-debian.check.log").replace("/etc/haproxy/errors/400.http", path)
    d = diagnose_failure(
        hp(
            "haproxy-errorfile-debian.check.log",
            config("haproxy", "haproxy-errorfile-standard.cfg"),
            image_ref="registry.example/combined:1",
            official_status="custom",
            log_text=text,
            legacy_category="missing_errorfile",
            knowledge=empty,
        )  # fmt: skip
    )
    out = d.to_dict()
    assert (out["owner"], out["confidence"]) == ("UNKNOWN", "LOW")
    assert "could not be checked" in out["explanation"] and out["owner"] != "PACKAGING_DIVERGENCE"


def test_owner_vocabulary_and_measured_lines_in_the_serialised_diagnosis() -> None:
    d = diagnose_failure(
        hp("haproxy-unix-socket.gateway.log", config("haproxy", "haproxy-unix-socket.cfg"), phase="start")
    )
    out = d.to_dict()
    assert out["owner"] == "ENVIRONMENT" and "responsibility" not in out
    assert out["pattern_category"] == "unix_socket_runtime_dir" and out["stderr_path"].startswith("logs/")
    assert any("/run/haproxy" in m for m in out["measured"])
    hp28 = diagnose_failure(hp("haproxy-2.8-server-curves.check.log", "global\n    ssl-default-server-curves X25519\n",
                               image_ref="haproxy:2.8", gateway_version="2.8.33-21143c5")).to_dict()  # fmt: skip
    assert hp28["owner"] == "CONFIG"
    assert any("ssl-default-server-curves" in m and "rejected on 2.8.33" in m for m in hp28["measured"])


def test_official_status_is_decided_by_digest_not_name() -> None:
    k = KNOWLEDGE
    recorded = next(i for i in k.images if i.ref == "haproxy:3.2")
    assert k.official_status("haproxy", "haproxy:3.2", [recorded.digest], recorded.image_id) == "official"
    assert k.official_status("haproxy", "registry.example/mine:1", [recorded.digest], None) == "official"
    assert k.official_status(
        "haproxy", "haproxy:3.2", ["haproxy@sha256:" + "0" * 64], "sha256:" + "1" * 64
    ) == ("name_matches_digest_differs")
    assert k.official_status("haproxy", "registry.example/mine:1", [], "sha256:" + "1" * 64) == "custom"


def test_name_matching_but_digest_differing_is_flagged_and_not_a_baseline() -> None:
    path = "/usr/local/etc/haproxy/errors/400.http"
    text = log("haproxy-errorfile-debian.check.log").replace("/etc/haproxy/errors/400.http", path)
    d = diagnose_failure(
        hp(
            "haproxy-errorfile-debian.check.log",
            config("haproxy", "haproxy-errorfile-standard.cfg"),
            official_status="name_matches_digest_differs",
            image_ref="haproxy:3.2-rebuilt",
            log_text=text,
            legacy_category="missing_errorfile",
            probe=FakeProbe(present={("haproxy:3.2", path)}, available={"haproxy:3.2"}),
        )  # fmt: skip
    )
    out = d.to_dict()
    # not official, so it is compared with the official reference instead of being taken as one
    assert (
        out["owner"] == "PACKAGING_DIVERGENCE"
        and out["image"]["official_status"] == "name_matches_digest_differs"
    )
    assert "not one of the recorded official digests" in out["explanation"]
    assert any("official digests" in m for m in out["measured"])


def test_a_moved_local_reference_tag_is_not_used_as_the_comparison_baseline() -> None:
    path = "/usr/local/etc/haproxy/errors/400.http"
    text = log("haproxy-errorfile-debian.check.log").replace("/etc/haproxy/errors/400.http", path)
    probe = FakeProbe(present={("haproxy:3.2", path)}, available={"haproxy:3.2"})
    probe.digests["haproxy:3.2"] = ["haproxy@sha256:" + "f" * 64]  # the local tag moved
    d = diagnose_failure(
        hp(
            "haproxy-errorfile-debian.check.log",
            config("haproxy", "haproxy-errorfile-standard.cfg"),
            official_status="custom",
            image_ref="registry.example/c:1",
            log_text=text,
            legacy_category="missing_errorfile",
            probe=probe,
        )  # fmt: skip
    )
    out = d.to_dict()
    assert not any(e.get("image") == "haproxy:3.2" and e["kind"] == "image_probe" for e in out["evidence"])
    assert any("not used as the comparison baseline" in m for m in out["measured"])
    assert out["confidence"] == "MEDIUM"  # fell back to the recorded measurement


# ---- multi-group rejections: the real nginx error texts ------------------------------------


def _list_config(groups: str) -> str:
    return config("nginx", "nginx-hybrid-explicit.conf").replace(
        "X25519MLKEM768:X25519:prime256v1:secp384r1", groups
    )


def test_nginx_names_every_unrecognised_group_when_several_are_invalid() -> None:
    """Real nginx 1.29 output for ssl_ecdh_curve X25519MLKEM_INVALID:FOO_BAR:X25519:prime256v1."""
    d = diagnose_failure(
        ctx(
            "nginx",
            "nginx-1.29-two-invalid-groups.check.log",
            _list_config("X25519MLKEM_INVALID:FOO_BAR:X25519:prime256v1"),
        )
    )
    assert (d.category, d.responsibility) == ("CONFIG_ERROR", "CONFIG_ERROR")
    assert d.subject == "X25519MLKEM_INVALID, FOO_BAR"
    assert "'X25519MLKEM_INVALID', 'FOO_BAR'" in d.explanation and "None" not in d.explanation


def test_a_rejected_list_of_known_names_is_named_in_full_and_not_blamed_on_one_entry() -> None:
    """Real nginx 1.29 output: the list holds the obsolete draft group, and the error names no entry."""
    d = diagnose_failure(
        ctx(
            "nginx",
            "nginx-1.29-draft-group.check.log",
            _list_config("X25519Kyber768Draft00:X25519MLKEM768:X25519"),
        )
    )
    assert d.subject == "X25519Kyber768Draft00"
    assert "'None'" not in d.explanation and "None" not in d.explanation
    assert "'X25519Kyber768Draft00:X25519MLKEM768:X25519'" in d.explanation
    assert "does not say which entry" in d.explanation
    assert "0x6399" in d.explanation and "likely cause" in d.explanation  # a candidate, not a finding
    assert (d.category, d.responsibility, d.confidence) == ("UNKNOWN_STARTUP_FAILURE", "UNKNOWN", "LOW")
    assert d.location and d.location["line"] and "X25519Kyber768Draft00" in d.location["text"]
    assert any(e.get("kind") == "group_list" for e in d.evidence)


def test_a_rejected_list_without_an_obsolete_group_names_all_entries() -> None:
    log = 'nginx: [emerg] SSL_CTX_set1_curves_list("X25519MLKEM768:X25519") failed\n'
    from pq_gateway_harness.diagnostics import extract

    r = extract.rejected_groups(log, {"x25519mlkem768", "x25519"})
    assert r is not None and r.basis == "list" and r.groups == ["X25519MLKEM768", "X25519"]


@pytest.mark.parametrize(
    ("log_name", "basis", "groups"),
    [
        ("nginx-1.25-mlkem.check.log", "named", ["X25519MLKEM768"]),
        ("nginx-1.25-invalid-group.check.log", "named", ["X25519MLKEM_INVALID"]),
        ("nginx-1.29-invalid-group.check.log", "unrecognised", ["X25519MLKEM_INVALID"]),
        ("nginx-1.29-two-invalid-groups.check.log", "unrecognised", ["X25519MLKEM_INVALID", "FOO_BAR"]),
        (
            "nginx-1.29-draft-group.check.log",
            "list",
            ["X25519Kyber768Draft00", "X25519MLKEM768", "X25519"],
        ),
    ],
)
def test_rejected_groups_on_the_real_logs(log_name: str, basis: str, groups: list[str]) -> None:
    from pq_gateway_harness.diagnostics import extract
    from pq_gateway_harness.diagnostics.engine import _CLASSICAL_GROUPS, _PQ_GROUPS

    r = extract.rejected_groups(log(log_name), _CLASSICAL_GROUPS | _PQ_GROUPS)
    assert r is not None and (r.basis, r.groups) == (basis, groups)


def test_no_nginx_group_rejection_ever_prints_none() -> None:
    for path in sorted(LOGS.glob("nginx-*.check.log")):
        text = path.read_text()
        if "SSL_CTX_set1_curves_list" not in text:
            continue
        d = diagnose_failure(ctx("nginx", path.name, config("nginx", "nginx-hybrid-explicit.conf")))
        assert "None" not in d.explanation and d.subject, path.name
