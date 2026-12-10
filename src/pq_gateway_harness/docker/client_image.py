"""The TLS client image. It is built locally from a short Dockerfile so nothing opaque is pulled."""

from __future__ import annotations

import re
import tempfile
from pathlib import Path

from pq_gateway_harness.docker.runner import Docker

CLIENT_DOCKERFILE = """\
FROM debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0
RUN apt-get update \\
 && apt-get install -y --no-install-recommends openssl ca-certificates \\
 && rm -rf /var/lib/apt/lists/*
ENTRYPOINT ["openssl"]
"""


def build_client_image(docker: Docker, ref: str) -> tuple[bool, str]:
    """Build the client image. Needs the network once (to fetch debian and OpenSSL)."""
    with tempfile.TemporaryDirectory() as tmp:
        dockerfile = Path(tmp) / "Dockerfile"
        dockerfile.write_text(CLIENT_DOCKERFILE, encoding="utf-8")
        done = docker.run(["build", "-t", ref, "-f", str(dockerfile), tmp], timeout=900)
    return done.returncode == 0, done.stdout + done.stderr


def client_openssl_version(docker: Docker, ref: str) -> str | None:
    done = docker.run(["run", "--rm", "--network", "none", ref, "version"])
    match = re.search(r"OpenSSL\s+[\w.]+", done.stdout)
    return match.group(0) if match else None
