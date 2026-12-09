#!/usr/bin/env python3
"""Record facts about the official nginx and HAProxy images as JSON.

Run it with the harness's Python, against images you have pulled; it never pulls. It uses the same
measurement code as `pq-gateway-harness diagnose` (src/pq_gateway_harness/knowledge/measure.py), so the
output is exactly what `diagnose` would write for these images, minus the capability probe.

    .venv/bin/python tools/record_official_image_facts.py nginx:1.25 nginx:1.27 nginx:1.29 \\
        haproxy:2.8 haproxy:3.0 haproxy:3.2 > src/pq_gateway_harness/knowledge/official_images.json
"""

from __future__ import annotations

import json
import sys

from pq_gateway_harness.docker.runner import Docker
from pq_gateway_harness.knowledge.measure import facts_document, measure_image


def main(refs: list[str]) -> None:
    docker = Docker()
    images = [measure_image(docker, ref) for ref in refs]
    missing = [i["ref"] for i in images if not i["present"]]
    if missing:
        raise SystemExit(f"not present locally (this tool never pulls): {', '.join(missing)}")
    for image in images:
        image.pop("present")
    print(json.dumps(facts_document(images, "tools/record_official_image_facts.py"), indent=2))


if __name__ == "__main__":
    main(sys.argv[1:])
