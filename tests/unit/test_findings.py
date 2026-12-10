from __future__ import annotations

import copy
import json
import re
from pathlib import Path
from typing import Any

import pytest

from pq_gateway_harness.findings import (
    default_keyword_finding,
    deferred_key_share_handshakes,
    find_default_keyword,
    in_affected_range,
    parse_version,
)
from pq_gateway_harness.gateways.registry import get_gateway
from pq_gateway_harness.reporting.summary import render_markdown, render_terminal
from pq_gateway_harness.results.schema import validate_manifest
from pq_gateway_harness.tls.parse import parse_s_client

ROOT = Path(__file__).resolve().parents[2]
EVIDENCE = ROOT / "docs" / "experiments" / "evidence" / "exp1"
NGINX = get_gateway("nginx")
HAPROXY = get_gateway("haproxy")
OPENSSL_355 = {"name": "OpenSSL", "version": "3.5.5", "evidence": "OpenSSL 3.5.5 27 Jan 2026"}


def _profile(trace: str) -> dict[str, Any]:
    """A baseline profile entry built the way the harness builds one, from a real saved trace."""
    out = parse_s_client("hybrid-deferred", (EVIDENCE / trace).read_text(), offers_pq=True).to_dict()
    out["offer_verified"] = True
    return out


def _constructed(**over: Any) -> dict[str, Any]:
    base = {
        "profile": "hybrid-deferred", "handshake_ok": True, "tls_version": "TLSv1.3", "offer_verified": True,
        "client_offered_groups": ["X25519MLKEM768", "X25519"], "client_key_shares": ["X25519"],
        "hello_retry_request": False, "hybrid_used": False, "negotiated_group": "X25519",
    }  # fmt: skip
    return {**base, **over}


# ---- reading the config -------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "line",
    [
        "ssl_ecdh_curve DEFAULT;",
        "ssl_ecdh_curve DEFAULT:-X448;",
        "ssl_ecdh_curve ?X25519MLKEM768/DEFAULT;",
        "ssl_conf_command Groups DEFAULT;",
        "ssl_conf_command Curves *DEFAULT:X25519;",
    ],
)
def test_nginx_group_lists_that_use_the_keyword_are_found(line: str) -> None:
    found = find_default_keyword(NGINX, f"http {{\n  server {{\n    {line}\n  }}\n}}\n")
    assert len(found) == 1 and found[0]["line"] == 3


@pytest.mark.parametrize(
    "line",
    [
        "ssl-default-bind-curves DEFAULT",
        "ssl-default-bind-curves DEFAULT:-X448",
        "ssl-default-bind-curves X25519:DEFAULT",
    ],
)
def test_haproxy_group_lists_that_use_the_keyword_are_found(line: str) -> None:
    assert len(find_default_keyword(HAPROXY, f"global\n    {line}\n")) == 1


@pytest.mark.parametrize(
    "text",
    [
        "ssl_ecdh_curve X25519MLKEM768:X25519;",  # a flat list says nothing about DEFAULT
        "# ssl_ecdh_curve DEFAULT;",  # a comment
        "ssl_ecdh_curve DEFAULTS;",  # a different word
        "ssl_ecdh_curve default;",  # only the upper-case keyword was tested
        "server_name DEFAULT;",  # not a group list
    ],
)
def test_lists_without_the_keyword_are_not_flagged(text: str) -> None:
    assert find_default_keyword(NGINX, text) == []


# ---- the version range, from the advisory ------------------------------------------------------------------


@pytest.mark.parametrize(
    ("version", "affected"),
    [("3.5.0", True), ("3.5.5", True), ("3.5.6", False), ("3.5.9", False), ("3.6.1", True), ("3.6.2", False),
     ("3.4.9", False), ("3.0.16", False), ("4.0.0", False), (None, False), ("", False)],
)  # fmt: skip
def test_the_affected_range_follows_the_advisory(version: str | None, affected: bool) -> None:
    assert in_affected_range(parse_version(version)) is affected


# ---- the three states, on real traces and on constructed handshakes --------------------------------------------


def test_the_symptom_on_upstream_3_5_5_is_observed_from_a_real_trace() -> None:
    profile = _profile("sserver-3.5.5__DEFAULT__hybrid-deferred.client-trace.txt")
    assert not profile["hello_retry_request"] and not profile["hybrid_used"]
    f = default_keyword_finding(NGINX, "ssl_ecdh_curve DEFAULT;", OPENSSL_355, [profile])
    assert f and (f["state"], f["confidence"]) == ("OBSERVED", "MEDIUM")
    assert f["observed_with_profile"] == "hybrid-deferred"


def test_the_debian_patched_nginx_image_is_not_exhibited_from_a_real_trace() -> None:
    profile = _profile("nginx__DEFAULT__hybrid-deferred.client-trace.txt")
    assert profile["hello_retry_request"] and profile["hybrid_used"]
    f = default_keyword_finding(NGINX, "ssl_ecdh_curve DEFAULT;", OPENSSL_355, [profile])
    assert f and (f["state"], f["confidence"]) == ("NOT_EXHIBITED", "MEDIUM")
    assert "distribution backport" in f["reason"]


def test_without_a_deferred_handshake_the_finding_is_low_confidence_and_says_it_is_unconfirmed() -> None:
    f = default_keyword_finding(NGINX, "ssl_ecdh_curve DEFAULT;", OPENSSL_355, [])
    assert f and (f["state"], f["confidence"]) == ("POSSIBLE", "LOW")
    assert "not confirmed" in f["reason"] and "backport" in f["reason"]
    assert f["observed_with_profile"] is None


def test_an_eager_client_does_not_count_as_a_deferred_handshake() -> None:
    eager = _constructed(client_key_shares=["X25519MLKEM768", "X25519"], hybrid_used=True)
    assert deferred_key_share_handshakes([eager]) == []
    f = default_keyword_finding(NGINX, "ssl_ecdh_curve DEFAULT;", OPENSSL_355, [eager])
    assert f and f["state"] == "POSSIBLE"


def test_an_unverified_or_failed_handshake_is_not_evidence() -> None:
    for bad in (
        _constructed(offer_verified=False),
        _constructed(handshake_ok=False),
        _constructed(tls_version="TLSv1.2"),
    ):
        assert deferred_key_share_handshakes([bad]) == []


def test_a_hybrid_group_selected_without_a_retry_is_neither_symptom_nor_recovery() -> None:
    odd = _constructed(hybrid_used=True, negotiated_group="X25519MLKEM768", hello_retry_request=False)
    f = default_keyword_finding(NGINX, "ssl_ecdh_curve DEFAULT;", OPENSSL_355, [odd])
    assert f and f["state"] == "POSSIBLE"


@pytest.mark.parametrize(
    "library",
    [
        {"name": "OpenSSL", "version": "3.5.9", "evidence": "x"},  # fixed upstream
        {"name": "OpenSSL", "version": "3.0.16", "evidence": "x"},  # a line the advisory says is not affected
        {"name": "AWS-LC", "version": None, "evidence": "x"},
        {"name": None, "version": None, "evidence": None},
        {"name": "OpenSSL", "version": None, "evidence": None},
    ],
)
def test_no_finding_when_the_library_is_not_in_the_affected_range(library: dict[str, Any]) -> None:
    assert default_keyword_finding(NGINX, "ssl_ecdh_curve DEFAULT;", library, [_constructed()]) is None


def test_no_finding_without_the_keyword() -> None:
    assert (
        default_keyword_finding(NGINX, "ssl_ecdh_curve X25519MLKEM768/X25519;", OPENSSL_355, [_constructed()])
        is None
    )


# ---- how it is reported ---------------------------------------------------------------------------------------------


def _manifest_with(finding: dict[str, Any] | None) -> dict[str, Any]:
    manifest = copy.deepcopy(json.loads((ROOT / "tests/fixtures/manifest_example.json").read_text()))
    manifest["schema_version"] = "1.4"
    if finding:
        manifest["results"][0]["config_findings"] = [finding]
    return manifest


def test_a_manifest_with_a_finding_validates_and_is_rendered() -> None:
    f = default_keyword_finding(NGINX, "http {\nssl_ecdh_curve DEFAULT;\n}", OPENSSL_355, [])
    manifest = _manifest_with(f)
    validate_manifest(manifest)
    for text in (render_terminal(manifest), render_markdown(manifest)):
        assert "DEFAULT_KEYWORD_IN_GROUP_LIST [POSSIBLE, confidence LOW]" in text
        assert "Config line 2: ssl_ecdh_curve DEFAULT;" in text


def test_a_manifest_without_a_finding_still_validates_and_shows_no_findings_section() -> None:
    manifest = _manifest_with(None)
    validate_manifest(manifest)
    assert "DEFAULT_KEYWORD" not in render_terminal(manifest) and "Config findings" not in render_markdown(
        manifest
    )


def test_an_unknown_state_is_rejected_by_the_schema() -> None:
    f = default_keyword_finding(NGINX, "ssl_ecdh_curve DEFAULT;", OPENSSL_355, [])
    assert f
    f["state"] = "VULNERABLE"
    with pytest.raises(Exception, match="VULNERABLE"):
        validate_manifest(_manifest_with(f))


def test_the_wording_never_says_vulnerable_exploitable_or_secure() -> None:
    texts = []
    for profiles in ([], [_profile("sserver-3.5.5__DEFAULT__hybrid-deferred.client-trace.txt")],
                     [_profile("nginx__DEFAULT__hybrid-deferred.client-trace.txt")]):  # fmt: skip
        f = default_keyword_finding(NGINX, "ssl_ecdh_curve DEFAULT;", OPENSSL_355, profiles)
        assert f
        texts.append(f["reason"])
    assert not re.search(
        r"\b(vulnerable|exploit\w*|secure|compliant|certified|safe)\b", " ".join(texts), re.I
    )
