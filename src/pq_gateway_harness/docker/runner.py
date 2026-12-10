"""Thin wrapper over the docker CLI that records every command it runs."""

from __future__ import annotations

import shutil
import subprocess
import time
from dataclasses import dataclass, field
from typing import Any

from pq_gateway_harness.utils.log import RunLog


class DockerUnavailable(Exception):
    pass


@dataclass
class CommandRecord:
    argv: list[str]
    exit_code: int
    duration_s: float


@dataclass
class Docker:
    log: RunLog = field(default_factory=RunLog)
    commands: list[CommandRecord] = field(default_factory=list)

    def run(
        self, args: list[str], timeout: float = 120, input_text: str | None = None
    ) -> subprocess.CompletedProcess[str]:
        argv = ["docker", *args]
        started = time.monotonic()
        try:
            # errors="replace": an h2 gateway sends binary frames that s_client prints raw
            done = subprocess.run(
                argv, capture_output=True, text=True, errors="replace", timeout=timeout, input=input_text
            )
        except subprocess.TimeoutExpired as exc:
            out = exc.stdout if isinstance(exc.stdout, str) else (exc.stdout or b"").decode(errors="replace")
            err = exc.stderr if isinstance(exc.stderr, str) else (exc.stderr or b"").decode(errors="replace")
            done = subprocess.CompletedProcess(argv, 124, out, err + f"\n[timed out after {timeout}s]")
        duration = round(time.monotonic() - started, 3)
        self.commands.append(CommandRecord(argv, done.returncode, duration))
        self.log.event("docker", argv=" ".join(argv), rc=done.returncode, s=duration)
        return done

    def available(self) -> bool:
        if not shutil.which("docker"):
            return False
        return subprocess.run(["docker", "info"], capture_output=True).returncode == 0

    def require(self) -> None:
        if not shutil.which("docker"):
            raise DockerUnavailable("the 'docker' command was not found. Install Docker first.")
        if subprocess.run(["docker", "info"], capture_output=True).returncode != 0:
            raise DockerUnavailable("Docker is installed but not running. Start it and retry.")

    def versions(self) -> dict[str, Any]:
        out = self.run(["version", "--format", "{{json .}}"])
        info: dict[str, Any] = {"client": None, "server": None}
        if out.returncode == 0:
            import json

            try:
                doc = json.loads(out.stdout)
                info["client"] = (doc.get("Client") or {}).get("Version")
                info["server"] = (doc.get("Server") or {}).get("Version")
            except ValueError:
                pass
        return info

    def image_exists(self, ref: str) -> bool:
        # `docker inspect --type image`, not `docker image inspect`: on Docker Desktop 4.45 (containerd
        # image store) the latter failed to resolve short names that `docker run` accepted.
        return self.run(["inspect", "--type", "image", ref]).returncode == 0
