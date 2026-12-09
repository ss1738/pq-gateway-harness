"""`diagnose`: measure, per image, the facts the harness would otherwise have to assume.

Writes the same versioned facts format as tools/record_official_image_facts.py (see
knowledge/measure.py), plus what only a local run knows: the TLS library and the PQ capability probe.
"""

from __future__ import annotations

import tempfile
from pathlib import Path
from typing import Any

from pq_gateway_harness.docker.images import inspect_image
from pq_gateway_harness.docker.runner import Docker
from pq_gateway_harness.docker.session import Harness
from pq_gateway_harness.gateways.registry import gateway_of_image, get_gateway
from pq_gateway_harness.knowledge.measure import facts_document, measure_image
from pq_gateway_harness.orchestrate import capability_probe


def diagnose(docker: Docker, client_image: str, refs: list[str]) -> dict[str, Any]:
    images: list[dict[str, Any]] = []
    with tempfile.TemporaryDirectory() as tmp:
        run_dir = Path(tmp)
        harness = Harness(docker, client_image, run_dir, 60, run_dir / "work" / "certs")
        harness.make_certs()
        for ref in refs:
            entry = measure_image(docker, ref)
            if entry["present"]:
                gateway_name, image = gateway_of_image(ref)
                info = inspect_image(docker, gateway_name, image, get_gateway(gateway_name))
                entry["pq_capability"] = capability_probe(harness, info, run_dir)
            images.append(entry)
    return facts_document(images, "pq-gateway-harness diagnose")
