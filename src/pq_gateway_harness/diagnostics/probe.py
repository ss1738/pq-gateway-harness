"""Checks run inside the target image, so a diagnosis rests on observation, not assumption."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Protocol

from pq_gateway_harness.docker.runner import Docker


@dataclass(frozen=True)
class PathCheck:
    image: str
    path: str
    exists: bool | None  # None: the check itself could not run
    command: list[str]
    exit_code: int | None

    def to_dict(self) -> dict[str, Any]:
        return {
            "image": self.image,
            "path": self.path,
            "exists": self.exists,
            "command": self.command,
            "exit_code": self.exit_code,
        }


class Probe(Protocol):
    def path(self, image: str, path: str) -> PathCheck: ...

    def user_exists(self, image: str, user: str) -> bool | None: ...

    def image_available(self, image: str) -> bool: ...


class ImageProbe:
    """Runs `test -e` and `getent` in a throwaway, network-less container of the image."""

    def __init__(self, docker: Docker) -> None:
        self.docker = docker
        self._paths: dict[tuple[str, str], PathCheck] = {}
        self._available: dict[str, bool] = {}

    def _run(self, image: str, argv: list[str]) -> tuple[list[str], int | None]:
        cmd = [
            "run",
            "--rm",
            "--network",
            "none",
            "--user",
            "root",
            "--entrypoint",
            argv[0],
            image,
            *argv[1:],
        ]
        done = self.docker.run(cmd, timeout=60)
        # 125/126/127 mean the container or the tool could not run: no answer, not "absent".
        return ["docker", *cmd], None if done.returncode in (125, 126, 127) else done.returncode

    def path(self, image: str, path: str) -> PathCheck:
        key = (image, path)
        if key not in self._paths:
            cmd, code = self._run(image, ["sh", "-c", 'test -e "$1"', "sh", path])
            exists = None if code is None else code == 0
            self._paths[key] = PathCheck(image, path, exists, cmd, code)
        return self._paths[key]

    def user_exists(self, image: str, user: str) -> bool | None:
        _, code = self._run(image, ["getent", "passwd", user])
        return None if code is None else code == 0

    def image_available(self, image: str) -> bool:
        if image not in self._available:
            self._available[image] = self.docker.image_exists(image)
        return self._available[image]
