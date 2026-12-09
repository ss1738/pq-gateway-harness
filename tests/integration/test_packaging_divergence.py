"""A live PACKAGING_DIVERGENCE: a custom image built from the pinned official HAProxy, minus its errors/."""

import json
import subprocess
import uuid
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from pq_gateway_harness.config.project import DEFAULT_CLIENT_IMAGE
from pq_gateway_harness.docker.runner import Docker
from pq_gateway_harness.orchestrate import RunOptions, execute_run
from tests.integration.conftest import ROOT

LOCK = json.loads((ROOT / "images.lock.json").read_text())
PINNED = LOCK["haproxy"]  # haproxy@sha256:...
OFFICIAL_TAG = "haproxy:3.2"


@pytest.fixture
def broken_image(tmp_path: Path) -> Iterator[str]:
    docker = Docker()
    if not docker.image_exists(PINNED):
        pytest.skip(f"{PINNED} is not present locally")
    tag = f"pqgh-divergence-test:{uuid.uuid4().hex[:8]}"
    (tmp_path / "Dockerfile").write_text(
        f"FROM {PINNED}\nUSER root\nRUN rm -rf /usr/local/etc/haproxy/errors\nUSER haproxy\n"
    )
    build = subprocess.run(
        ["docker", "build", "--pull=false", "-q", "-t", tag, str(tmp_path)], capture_output=True, text=True
    )
    if build.returncode != 0:
        pytest.skip(f"could not build the throwaway image: {build.stderr.strip()[:200]}")
    try:
        yield tag
    finally:
        subprocess.run(["docker", "rmi", "-f", tag], capture_output=True)


def test_missing_errors_dir_in_a_custom_image_is_a_measured_packaging_divergence(
    tmp_path: Path, broken_image: str
) -> None:
    docker = Docker()
    if not docker.image_exists(OFFICIAL_TAG):
        pytest.skip(f"{OFFICIAL_TAG} is not present")
    cfg_dir = tmp_path / "cfg"
    cfg_dir.mkdir()
    (cfg_dir / "haproxy-errorfile-standard.cfg").write_text(
        (ROOT / "configs/synthetic/haproxy/haproxy-errorfile-standard.cfg").read_text()
    )
    run_dir = execute_run(
        RunOptions(
            inputs=[cfg_dir], images=[f"haproxy={broken_image}"], output_dir=tmp_path / "out",
            client_image=DEFAULT_CLIENT_IMAGE, mutations=[],
        )
    )  # fmt: skip
    doc: dict[str, Any] = json.loads((run_dir / "manifest.json").read_text())
    start = doc["results"][0]["baseline"]["start"]
    assert not start["started"]
    diag = start["diagnosis"]
    assert (diag["pattern_category"], diag["owner"], diag["confidence"]) == (
        "missing_errorfile", "PACKAGING_DIVERGENCE", "HIGH"
    )  # fmt: skip
    assert diag["subject"] == "/usr/local/etc/haproxy/errors/400.http"
    measured = "\n".join(diag["measured"])
    assert f"is absent in {broken_image}" in measured, measured  # the tested image
    assert f"exists in {OFFICIAL_TAG}" in measured, measured  # the official image
    assert diag["expected_in_official_image"]["status"] == "no"
    assert (run_dir / diag["path"]).is_file()
    assert docker.image_exists(OFFICIAL_TAG)
