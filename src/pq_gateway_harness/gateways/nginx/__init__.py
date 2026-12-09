"""nginx gateway."""

from __future__ import annotations

import re

from pq_gateway_harness.gateways.base import CertRef, Gateway, strip_comments


class Nginx(Gateway):
    name = "nginx"
    config_path = "/etc/nginx/nginx.conf"
    config_suffixes = (".conf",)
    classical_groups = "X25519:prime256v1:secp384r1"

    def check_cmd(self) -> list[str]:
        return ["nginx", "-t"]

    def run_cmd(self, text: str) -> list[str]:
        # A config that already sets `daemon` must not be given the directive twice.
        if re.search(r"^\s*daemon\s", strip_comments(text), re.M):
            return ["nginx"]
        return ["nginx", "-g", "daemon off;"]

    def version_cmds(self) -> list[list[str]]:
        return [["nginx", "-V"], ["openssl", "version"]]

    def tls_ports(self, text: str) -> list[int]:
        ports: list[int] = []
        for match in re.finditer(r"\blisten\s+([^;]+);", strip_comments(text)):
            args = match.group(1).split()
            if "ssl" not in args[1:] and "quic" not in args[1:]:
                continue
            address = args[0]
            tail = address.rsplit(":", 1)[-1]
            if tail.isdigit() and int(tail) not in ports:
                ports.append(int(tail))
        return ports

    def cert_refs(self, text: str) -> list[CertRef]:
        refs: list[CertRef] = []
        for directive, value in re.findall(
            r"\b(ssl_certificate|ssl_certificate_key)\s+([^;]+);", strip_comments(text)
        ):
            path = value.strip().strip("\"'")
            if path.startswith("/") and "$" not in path:
                refs.append(CertRef(path, "key" if directive.endswith("_key") else "crt"))
        return refs

    def group_lists(self, text: str) -> list[str]:
        return [
            m.group(1).strip()
            for m in re.finditer(r"^\s*ssl_ecdh_curve\s+([^;]+);", strip_comments(text), re.M)
        ]

    def looks_like_full_config(self, text: str) -> bool:
        body = strip_comments(text)
        return bool(re.search(r"^\s*events\s*\{", body, re.M)) and bool(
            re.search(r"^\s*(http|stream)\s*\{", body, re.M)
        )

    def capability_probe_config(self, port: int) -> str:
        return (
            "worker_processes 1;\npid /tmp/nginx.pid;\nerror_log /dev/stderr info;\n"
            "events { worker_connections 64; }\nhttp {\n  access_log off;\n"
            f"  server {{\n    listen {port} ssl;\n"
            "    ssl_certificate /etc/pqgh/site.crt;\n    ssl_certificate_key /etc/pqgh/site.key;\n"
            "    ssl_protocols TLSv1.2 TLSv1.3;\n"
            f"    ssl_ecdh_curve {self.pq_group}:X25519:prime256v1;\n"
            '    return 200 "ok\\n";\n  }\n}\n'
        )
