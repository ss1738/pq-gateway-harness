"""CVE-2026-2673 check against the real pinned images. Expectations were measured first, see
docs/experiments/01-cve-2026-2673.md: the nginx image links Debian's OpenSSL 3.5.5-1~deb13u2 (below 3.5.6
upstream, patched by Debian) and recovers with a HelloRetryRequest; the HAProxy image links 3.5.9."""

import json
from pathlib import Path
from typing import Any

import pytest

from pq_gateway_harness.config.project import DEFAULT_CLIENT_IMAGE
from pq_gateway_harness.orchestrate import RunOptions, execute_run
from tests.integration.conftest import ROOT

NGINX = (ROOT / "configs/synthetic/nginx/nginx-hybrid-explicit.conf").read_text()
HAPROXY = (ROOT / "configs/synthetic/haproxy/haproxy-hybrid-explicit.cfg").read_text()
NGINX_LIST = "X25519MLKEM768:X25519:prime256v1:secp384r1"
HAPROXY_LIST = "X25519MLKEM768:X25519:P-256:P-384"


def _keyword(result: dict[str, Any]) -> list[dict[str, Any]]:
    """The DEFAULT-keyword findings only; the ticket-key finding is covered in test_ticket_finding.py."""
    return [f for f in result.get("config_findings", []) if f["id"] == "DEFAULT_KEYWORD_IN_GROUP_LIST"]


def _run(tmp: Path, profiles: list[str], tickets: bool = False) -> dict[str, dict[str, Any]]:
    cfg = tmp / "cfg"
    cfg.mkdir()
    (cfg / "nginx-default.conf").write_text(NGINX.replace(NGINX_LIST, "DEFAULT"))
    (cfg / "nginx-flat.conf").write_text(NGINX)
    (cfg / "haproxy-default.cfg").write_text(HAPROXY.replace(HAPROXY_LIST, "DEFAULT"))
    run_dir = execute_run(
        RunOptions(
            inputs=[cfg], images=["nginx:1.29", "haproxy:3.2"], output_dir=tmp / "out",
            client_image=DEFAULT_CLIENT_IMAGE, profiles=profiles, check_ticket_keys=tickets,
        )
    )  # fmt: skip
    doc = json.loads((run_dir / "manifest.json").read_text())
    names = {c["id"]: Path(c["path"]).name for c in doc["configs"]}
    return {names[r["config_id"]]: r for r in doc["results"]}


@pytest.fixture(scope="module")
def with_deferred(tmp_path_factory: pytest.TempPathFactory) -> dict[str, dict[str, Any]]:
    return _run(
        tmp_path_factory.mktemp("findings-deferred"), ["browser-like", "hybrid-deferred"], tickets=True
    )


@pytest.fixture(scope="module")
def without_deferred(tmp_path_factory: pytest.TempPathFactory) -> dict[str, dict[str, Any]]:
    return _run(tmp_path_factory.mktemp("findings-plain"), ["browser-like"])


def test_nginx_image_with_default_and_a_deferring_client_is_not_exhibited(
    with_deferred: dict[str, Any],
) -> None:
    [finding] = _keyword(with_deferred["nginx-default.conf"])
    assert (finding["state"], finding["confidence"]) == ("NOT_EXHIBITED", "MEDIUM")
    assert finding["observed_with_profile"] == "hybrid-deferred"
    assert finding["library"]["version"] == "3.5.5"
    profile = {p["profile"]: p for p in with_deferred["nginx-default.conf"]["baseline"]["profiles"]}[
        "hybrid-deferred"
    ]
    assert profile["client_key_shares"] == ["X25519"] and profile["offer_verified"]
    assert profile["hello_retry_request"] is True and profile["negotiated_group"] == "X25519MLKEM768"


def test_the_same_image_without_a_deferring_client_is_only_a_low_confidence_possibility(
    without_deferred: dict[str, Any],
) -> None:
    [finding] = _keyword(without_deferred["nginx-default.conf"])
    assert (finding["state"], finding["confidence"]) == ("POSSIBLE", "LOW")
    assert finding["observed_with_profile"] is None


def test_no_finding_without_the_keyword(with_deferred: dict[str, Any]) -> None:
    assert _keyword(with_deferred["nginx-flat.conf"]) == []


def test_no_finding_on_the_haproxy_image_whose_library_is_outside_the_affected_range(
    with_deferred: dict[str, Any],
) -> None:
    assert _keyword(with_deferred["haproxy-default.cfg"]) == []
    profile = {p["profile"]: p for p in with_deferred["haproxy-default.cfg"]["baseline"]["profiles"]}[
        "hybrid-deferred"
    ]
    assert profile["hello_retry_request"] is True and profile["negotiated_group"] == "X25519MLKEM768"


def test_a_flat_list_keeps_a_deferring_client_on_a_classical_group_by_design(
    with_deferred: dict[str, Any],
) -> None:
    profile = {p["profile"]: p for p in with_deferred["nginx-flat.conf"]["baseline"]["profiles"]}[
        "hybrid-deferred"
    ]
    assert profile["hello_retry_request"] is False and profile["negotiated_group"] == "X25519"


def test_ticket_key_finding_is_recorded_on_a_real_run_and_hello_size_is_measured(
    with_deferred: dict[str, Any],
) -> None:
    flat = with_deferred["nginx-flat.conf"]
    [ticket] = [f for f in flat["config_findings"] if f["id"] == "TICKET_KEYS_NOT_PERSISTENT"]
    assert (ticket["state"], ticket["confidence"], ticket["cve"]) == ("POSSIBLE", "LOW", None)
    sizes = {p["profile"]: p["client_hello_bytes"] for p in flat["baseline"]["profiles"]}
    assert all(isinstance(v, int) and v > 0 for v in sizes.values())
    assert sizes["hybrid-deferred"] < sizes["browser-like"]


def test_ticket_finding_is_absent_unless_asked_for(without_deferred: dict[str, Any]) -> None:
    for result in without_deferred.values():
        assert all(f["id"] != "TICKET_KEYS_NOT_PERSISTENT" for f in result.get("config_findings", []))
