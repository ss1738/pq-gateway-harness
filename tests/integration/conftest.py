"""Integration tests need Docker, the TLS client image and the gateway images; skip otherwise."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from pq_gateway_harness.config.project import DEFAULT_CLIENT_IMAGE
from pq_gateway_harness.docker.runner import Docker
from pq_gateway_harness.orchestrate import RunOptions, execute_run

ROOT = Path(__file__).resolve().parents[2]
IMAGES = ["nginx:1.29", "haproxy:3.2"]


def _skip_reason() -> str | None:
    docker = Docker()
    if not docker.available():
        return "Docker is not available"
    for ref in [DEFAULT_CLIENT_IMAGE, *IMAGES]:
        if not docker.image_exists(ref):
            return f"image {ref} is not present (run 'pq-gateway-harness init --pull')"
    return None


def pytest_collection_modifyitems(items: list[pytest.Item]) -> None:
    reason = _skip_reason()
    for item in items:
        if "integration" in str(item.path):
            item.add_marker(pytest.mark.integration)
            if reason:
                item.add_marker(pytest.mark.skip(reason=reason))


def run_demo(
    out: Path, images: list[str] | None = None, mutations: list[str] | None = None
) -> dict[str, Any]:
    run_dir = execute_run(
        RunOptions(
            inputs=[ROOT / "configs" / "synthetic"],
            images=images or IMAGES,
            output_dir=out,
            client_image=DEFAULT_CLIENT_IMAGE,
            mutations=mutations or ["hybrid-removal"],
        )
    )
    doc: dict[str, Any] = json.loads((run_dir / "manifest.json").read_text())
    doc["_dir"] = str(run_dir)
    return doc


@pytest.fixture(scope="session")
def demo(tmp_path_factory: pytest.TempPathFactory) -> dict[str, Any]:
    return run_demo(tmp_path_factory.mktemp("demo"))


def result(doc: dict[str, Any], config_id: str, image: str | None = None) -> dict[str, Any]:
    for r in doc["results"]:
        if r["config_id"] == config_id and (image is None or r["image_ref"] == image):
            found: dict[str, Any] = r
            return found
    raise KeyError(config_id)
