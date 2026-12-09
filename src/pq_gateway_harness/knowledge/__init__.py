"""Recorded, measured facts about the official nginx and HAProxy images.

Nothing here is assumed: every fact in official_images.json was produced by
tools/record_official_image_facts.py against a specific image digest on a specific date. Facts are
used in two ways: to explain a diagnosis ("the official image behaves the same"), and as a fallback
when the reference image is not available locally. When the target image can be probed directly,
the probe wins and the recorded fact is only supporting context.
"""

from __future__ import annotations

import json
import re
from collections.abc import Sequence
from dataclasses import dataclass
from importlib import resources
from typing import Any


@dataclass(frozen=True)
class ReferenceImage:
    ref: str  # e.g. "haproxy:3.2"
    gateway: str
    gateway_version: str
    digest: str | None
    image_id: str | None
    paths: dict[str, bool]
    keywords: dict[str, dict[str, Any]]


class Knowledge:
    def __init__(self, doc: dict[str, Any]) -> None:
        if doc.get("schema_version") != 1:
            raise ValueError(f"unsupported knowledge schema_version {doc.get('schema_version')!r}")
        self.version: int = doc["knowledge_version"]
        self.measured_utc: str = doc["measured_utc"]
        self.images = [
            ReferenceImage(
                ref=i["ref"],
                gateway=i["gateway"],
                gateway_version=i["gateway_version"],
                digest=i.get("digest"),
                image_id=i.get("id"),
                paths=dict(i.get("paths", {})),
                keywords=dict(i.get("keywords", {})),
            )
            for i in doc["images"]
        ]

    @staticmethod
    def series(version: str | None) -> str | None:
        """'2.8.33-21143c5' -> '2.8'."""
        match = re.match(r"(\d+)\.(\d+)", version or "")
        return f"{match.group(1)}.{match.group(2)}" if match else None

    def reference_for(self, gateway: str, version: str | None) -> ReferenceImage | None:
        series = self.series(version)
        for image in self.images:
            if image.gateway == gateway and self.series(image.gateway_version) == series:
                return image
        return None

    def official_status(self, gateway: str, ref: str, digests: list[str | None], image_id: str | None) -> str:
        """'official' only if the image's digest or id is one recorded in official_images.json.

        'name_matches_digest_differs': the name is the official one (nginx, haproxy, ...) but the
        digest is not a recorded official digest (a moved tag, a rebuilt or modified image).
        'custom': the name is not an official one.
        """
        recorded = [i for i in self.images if i.gateway == gateway]
        mine = [*digests, image_id]
        if digests_match(mine, [x for i in recorded for x in (i.digest, i.image_id)]):
            return "official"
        return "name_matches_digest_differs" if is_official_ref(gateway, ref) else "custom"

    def path_fact(self, gateway: str, version: str | None, path: str) -> bool | None:
        """Was `path` present in the official image of this series? None if never measured."""
        ref = self.reference_for(gateway, version)
        return ref.paths.get(path) if ref else None

    def keyword_facts(self, gateway: str, keyword: str) -> dict[str, list[str]]:
        """Versions on which the keyword was measured as accepted / rejected."""
        facts: dict[str, list[str]] = {"accepted": [], "rejected": []}
        for image in self.images:
            if image.gateway != gateway or keyword not in image.keywords:
                continue
            key = "accepted" if image.keywords[keyword]["accepted"] else "rejected"
            facts[key].append(image.gateway_version.split("-")[0])
        return facts


def _sha(value: str | None) -> str | None:
    """'nginx@sha256:abc' / 'sha256:abc' -> 'sha256:abc'."""
    if not value:
        return None
    return value[value.index("sha256:") :] if "sha256:" in value else None


def digests_match(a: Sequence[str | None], b: Sequence[str | None]) -> bool:
    left = {_sha(x) for x in a} - {None}
    right = {_sha(x) for x in b} - {None}
    return bool(left & right)


def is_official_ref(gateway: str, ref: str) -> bool:
    """Is `ref` the Docker Official Image by name (nginx, haproxy, docker.io/library/...)?

    This is a statement about the name only. A tag or digest under that name is whatever the
    registry served, and nothing here proves a local image was never modified.
    """
    name = ref.split("@", 1)[0]
    if ":" in name.rsplit("/", 1)[-1]:
        name = name.rsplit(":", 1)[0]
    for prefix in ("docker.io/", "index.docker.io/", "registry-1.docker.io/"):
        name = name.removeprefix(prefix)
    return name.removeprefix("library/") == gateway


def load_knowledge() -> Knowledge:
    text = (resources.files("pq_gateway_harness.knowledge") / "official_images.json").read_text("utf-8")
    return Knowledge(json.loads(text))
