"""Lookup of supported gateways."""

from __future__ import annotations

import re
from pathlib import Path

from pq_gateway_harness.gateways.base import Gateway
from pq_gateway_harness.gateways.haproxy import HAProxy
from pq_gateway_harness.gateways.nginx import Nginx

GATEWAYS: dict[str, Gateway] = {"nginx": Nginx(), "haproxy": HAProxy()}


def get_gateway(name: str) -> Gateway:
    try:
        return GATEWAYS[name]
    except KeyError:
        raise ValueError(f"unsupported gateway {name!r}; supported: {', '.join(GATEWAYS)}") from None


def infer_gateway(path: Path, text: str) -> str | None:
    """Infer the gateway from the file extension and content. None when it cannot be told."""
    if path.suffix == ".cfg":
        return "haproxy"
    nginx, haproxy = GATEWAYS["nginx"], GATEWAYS["haproxy"]
    if nginx.looks_like_full_config(text):
        return "nginx"
    if (
        path.suffix == ".conf"
        and haproxy.looks_like_full_config(text)
        and not re.search(r"^\s*(events|http|server)\s*\{", text, re.M)
    ):
        return "haproxy"
    return None


def gateway_of_image(ref: str) -> tuple[str, str]:
    """Split an image argument into (gateway, image reference).

    Accepts 'nginx:1.29', 'haproxy@sha256:...', or an explicit 'gateway=registry/x/y:tag'.
    """
    if "=" in ref.split("/", 1)[0] and ref.split("=", 1)[0] in GATEWAYS:
        gateway, image = ref.split("=", 1)
        return gateway, image
    base = ref.rsplit("/", 1)[-1].lower()
    for name in GATEWAYS:
        if name in base:
            return name, ref
    raise ValueError(f"cannot tell which gateway image {ref!r} is; write it as nginx={ref} or haproxy={ref}")
