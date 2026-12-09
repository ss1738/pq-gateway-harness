"""HAProxy gateway."""

from __future__ import annotations

import re

from pq_gateway_harness.gateways.base import CertRef, Gateway, strip_comments


class HAProxy(Gateway):
    name = "haproxy"
    config_path = "/usr/local/etc/haproxy/haproxy.cfg"
    config_suffixes = (".cfg",)
    classical_groups = "X25519:P-256:P-384"

    def check_cmd(self) -> list[str]:
        return ["haproxy", "-c", "-f", self.config_path]

    def run_cmd(self, text: str) -> list[str]:
        return ["haproxy", "-db", "-f", self.config_path]

    def version_cmds(self) -> list[list[str]]:
        return [["haproxy", "-vv"]]

    def tls_ports(self, text: str) -> list[int]:
        ports: list[int] = []
        for match in re.finditer(r"^\s*bind\s+(\S+)(.*)$", strip_comments(text), re.M):
            if not re.search(r"\bssl\b", match.group(2)):
                continue
            tail = match.group(1).rsplit(":", 1)[-1]
            if tail.isdigit() and int(tail) not in ports:
                ports.append(int(tail))
        return ports

    def cert_refs(self, text: str) -> list[CertRef]:
        refs: list[CertRef] = []
        for path in re.findall(r"\bcrt\s+(/\S+)", strip_comments(text)):
            if "$" not in path:
                refs.append(CertRef(path, "pem"))
        return refs

    def group_lists(self, text: str) -> list[str]:
        body = strip_comments(text)
        found = [m.group(1) for m in re.finditer(r"^\s*ssl-default-bind-curves\s+(\S+)", body, re.M)]
        found += [m.group(1) for m in re.finditer(r"^\s*bind\b[^\n]*?\scurves\s+(\S+)", body, re.M)]
        return found

    def looks_like_full_config(self, text: str) -> bool:
        body = strip_comments(text)
        return bool(re.search(r"^\s*(global|defaults|frontend|listen)\b", body, re.M))

    def capability_probe_config(self, port: int) -> str:
        return (
            "global\n"
            f"    ssl-default-bind-curves {self.pq_group}:X25519:P-256\n"
            "defaults\n    mode http\n    timeout connect 5s\n    timeout client 5s\n"
            "    timeout server 5s\n"
            f"frontend probe\n    bind :{port} ssl crt /etc/pqgh/site.pem\n"
            "    http-request return status 200 content-type text/plain string ok\n"
        )
