"""Version-specific HAProxy behaviour, observed on the real official images."""

from pathlib import Path

import pytest

from pq_gateway_harness.config.project import DEFAULT_CLIENT_IMAGE
from pq_gateway_harness.docker.runner import Docker
from pq_gateway_harness.orchestrate import RunOptions, execute_run
from tests.integration.conftest import ROOT


def _run(tmp: Path, image: str) -> dict:
    import json

    cfg_dir = tmp / "cfg"
    cfg_dir.mkdir()
    text = (ROOT / "configs/synthetic/haproxy/haproxy-hybrid-explicit.cfg").read_text()
    (cfg_dir / "haproxy-server-curves.cfg").write_text(
        text.replace("global\n", "global\n    ssl-default-server-curves X25519:prime256v1\n", 1)
    )
    run_dir = execute_run(
        RunOptions(
            inputs=[cfg_dir], images=[image], output_dir=tmp / "out",
            client_image=DEFAULT_CLIENT_IMAGE, mutations=[],
        )
    )  # fmt: skip
    doc: dict = json.loads((run_dir / "manifest.json").read_text())
    result: dict = doc["results"][0]
    return result


def _need(image: str) -> None:
    if not Docker().image_exists(image):
        pytest.skip(f"{image} is not present")


def test_haproxy_28_rejects_ssl_default_server_curves_with_a_version_specific_diagnosis(
    tmp_path: Path,
) -> None:
    _need("haproxy:2.8")
    diag = _run(tmp_path, "haproxy:2.8")["baseline"]["start"]["diagnosis"]
    assert (diag["category"], diag["confidence"]) == ("UNKNOWN_DIRECTIVE", "HIGH")
    assert diag["location"]["line"] == 3 and "ssl-default-bind-curves" in diag["explanation"]


@pytest.mark.parametrize("image", ["haproxy:3.0", "haproxy:3.2"])
def test_haproxy_30_and_32_accept_ssl_default_server_curves(tmp_path: Path, image: str) -> None:
    _need(image)
    start = _run(tmp_path, image)["baseline"]["start"]
    assert start["started"] and start.get("diagnosis") is None
