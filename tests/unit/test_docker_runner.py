"""Binary output from a container must not crash the harness (found by the experiment 9 corpus:
nginx with `http2 on` sends an HTTP/2 SETTINGS frame that s_client prints raw)."""

import subprocess
from typing import Any

import pytest

from pq_gateway_harness.docker.runner import Docker

# the SETTINGS frame bytes captured in docs/experiments/evidence/exp9/surprise-utf8/raw-tls12-only.bin
H2_SETTINGS = bytes.fromhex("000012040000000000000300000080000400010000000500ffffff")


def test_non_utf8_container_output_is_decoded_with_replacement(monkeypatch: pytest.MonkeyPatch) -> None:
    real_run = subprocess.run

    def fake_run(argv: list[str], **kwargs: Any) -> subprocess.CompletedProcess[Any]:
        # run the real decoding path against a real process that prints the captured bytes
        code = f"import sys; sys.stdout.buffer.write(bytes.fromhex({H2_SETTINGS.hex()!r}))"
        return real_run(["python3", "-c", code], **kwargs)

    monkeypatch.setattr(subprocess, "run", fake_run)
    done = Docker().run(["run", "x"])
    assert done.returncode == 0
    assert "�" in done.stdout and len(done.stdout) == len(H2_SETTINGS)
