"""Run one config on one image: check it, start it offline, probe it with real TLS clients."""

from __future__ import annotations

import re
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from pq_gateway_harness.clients.spec import ClientProfile
from pq_gateway_harness.config.model import ConfigEntry, OriginTarget
from pq_gateway_harness.docker.classify import FailureInfo, classify_failure
from pq_gateway_harness.docker.runner import Docker
from pq_gateway_harness.gateways.base import Gateway, template_marker
from pq_gateway_harness.gateways.registry import get_gateway
from pq_gateway_harness.tls.origin_log import (
    http_reached_client,
    origin_hybrid,
    origin_log_delta,
    parse_origin_log,
)
from pq_gateway_harness.tls.parse import ProbeOutcome, parse_s_client

SNI = "app.test"
CERT_FILES = {"crt": "site.crt", "key": "site.key", "pem": "site.pem"}
HTTP_GET = "GET / HTTP/1.1\r\nHost: app.test\r\nConnection: close\r\n\r\n"


@dataclass
class StartInfo:
    started: bool
    phase: str | None = None  # None when started; else precheck | check | start | environment
    check_exit_code: int | None = None
    failure: FailureInfo | None = None
    duration_s: float = 0.0
    check_log: str | None = None  # paths relative to the run directory
    gateway_log: str | None = None
    port: int | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "started": self.started,
            "phase": self.phase,
            "port": self.port,
            "check_exit_code": self.check_exit_code,
            "failure": self.failure.to_dict() if self.failure else None,
            "duration_s": self.duration_s,
            "check_log": self.check_log,
            "gateway_log": self.gateway_log,
        }


@dataclass
class ConfigRun:
    key: str
    start: StartInfo
    profiles: list[ProbeOutcome] = field(default_factory=list)
    profile_logs: dict[str, str] = field(default_factory=dict)
    profile_commands: dict[str, list[str]] = field(default_factory=dict)
    profile_exit_codes: dict[str, int] = field(default_factory=dict)
    profile_defs: dict[str, ClientProfile] = field(default_factory=dict)
    origin_leg: dict[str, Any] | None = None


def slug(text: str) -> str:
    return re.sub(r"[^A-Za-z0-9_.-]+", "_", text).strip("_")


class Harness:
    """Shared state for a run: docker, the client image, throwaway certificates, output dir."""

    def __init__(self, docker: Docker, client_image: str, run_dir: Path, timeout: int, certs: Path) -> None:
        self.docker = docker
        self.client_image = client_image
        self.run_dir = run_dir
        self.timeout = timeout
        self.certs = certs
        self.work = run_dir / "work"

    # ---- certificates -------------------------------------------------------------------

    def make_certs(self) -> None:
        self.certs.mkdir(parents=True, exist_ok=True)
        script = (
            "openssl req -x509 -newkey rsa:2048 -nodes -days 30 -subj /CN=app.test "
            "-keyout /c/site.key -out /c/site.crt 2>/dev/null && "
            "cat /c/site.crt /c/site.key > /c/site.pem && chmod 644 /c/*"
        )
        done = self.docker.run(
            [
                "run",
                "--rm",
                "--network",
                "none",
                "-v",
                f"{self.certs}:/c",
                "--entrypoint",
                "sh",
                self.client_image,
                "-c",
                script,
            ]
        )
        if done.returncode != 0 or not (self.certs / "site.pem").exists():
            raise RuntimeError(f"could not generate the throwaway certificate: {done.stderr}")

    # ---- helpers ------------------------------------------------------------------------

    def _rel(self, path: Path) -> str:
        return str(path.relative_to(self.run_dir))

    def _write(self, folder: str, name: str, text: str) -> str:
        path = self.run_dir / folder / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
        return self._rel(path)

    def _container_args(self, gateway: Gateway, entry: ConfigEntry, cfg_file: Path) -> list[str]:
        args = ["-v", f"{cfg_file}:{gateway.config_path}:ro", "-v", f"{self.certs}:/etc/pqgh:ro"]
        for mount in entry.mounts:
            args += ["-v", mount]
        if entry.provision_certs:
            for ref in gateway.cert_refs(entry.text):
                if not ref.path.startswith("/etc/pqgh/"):
                    args += ["-v", f"{self.certs / CERT_FILES[ref.kind]}:{ref.path}:ro"]
        for host in entry.add_hosts:
            args += ["--add-host", host if ":" in host else f"{host}:127.0.0.1"]
        for path in entry.tmpfs:
            args += ["--tmpfs", path]
        return args

    def supplied_paths(self, gateway: Gateway, entry: ConfigEntry) -> list[str]:
        """Container paths the harness itself provides, mirroring `_container_args`. Used to say, with
        evidence, that a missing file was not something the harness supplied."""
        paths = [gateway.config_path, *(f"/etc/pqgh/{name}" for name in CERT_FILES.values())]
        paths += [m.split(":")[1] for m in entry.mounts if ":" in m]
        paths += list(entry.tmpfs)
        if entry.provision_certs:
            paths += [ref.path for ref in gateway.cert_refs(entry.text)]
        return paths

    def _client_probe(
        self,
        container: str,
        port: int,
        profile_args: list[str],
        request: str | None = None,
    ) -> Any:
        extra = ["-ign_eof"] if request else []
        return self.docker.run(
            [
                "run",
                "--rm",
                "-i",
                "--network",
                f"container:{container}",
                self.client_image,
                "s_client",
                "-connect",
                f"127.0.0.1:{port}",
                "-servername",
                SNI,
                "-alpn",
                "h2,http/1.1",
                "-trace",
                *extra,
                *profile_args,
            ],
            timeout=45,
            input_text=request or "",
        )

    # ---- the run ------------------------------------------------------------------------

    def run_config(
        self,
        key: str,
        gateway: Gateway,
        image: str,
        entry: ConfigEntry,
        text: str,
        profiles: list[ClientProfile],
        port: int | None = None,
    ) -> ConfigRun:
        started = time.monotonic()

        def fail(phase: str, info: FailureInfo, **kw: Any) -> ConfigRun:
            start = StartInfo(
                False, phase, failure=info, duration_s=round(time.monotonic() - started, 3), **kw
            )
            return ConfigRun(key, start)

        marker = template_marker(text)
        if marker:
            return fail("precheck", classify_marker(marker))
        chosen = port or entry.port
        ports = [chosen] if chosen else gateway.tls_ports(text)
        if not ports:
            return fail("precheck", _simple("no_tls_listener", "no TLS listener found in the config"))
        if len(set(ports)) > 1:
            return fail("precheck", _simple("ambiguous_tls_port", f"TLS ports found: {sorted(set(ports))}"))
        port = ports[0]

        cfg_dir = self.work / key
        cfg_dir.mkdir(parents=True, exist_ok=True)
        cfg_file = cfg_dir / ("config" + entry.path.suffix)
        cfg_file.write_text(text, encoding="utf-8")
        base = self._container_args(gateway, entry, cfg_file)
        binary, *check_rest = gateway.check_cmd()

        # 1. The gateway's own syntax check.
        check = self.docker.run(
            [
                "run",
                "--rm",
                "--network",
                "none",
                "--user",
                "root",
                *base,
                "--entrypoint",
                binary,
                image,
                *check_rest,
            ]
        )
        check_text = check.stdout + check.stderr
        check_log = self._write("logs", f"{key}.check.log", check_text)
        if check.returncode != 0:
            return fail(
                "check",
                classify_failure(gateway.name, check_text),
                check_exit_code=check.returncode,
                check_log=check_log,
                port=port,
            )

        # 2. Start it with no network at all; a client container joins its network namespace.
        name = f"pqgh-{uuid.uuid4().hex[:10]}"
        run_binary, *run_rest = gateway.run_cmd(text)
        created = self.docker.run(
            [
                "run",
                "-d",
                "--name",
                name,
                "--network",
                "none",
                "--user",
                "root",
                *base,
                "--entrypoint",
                run_binary,
                image,
                *run_rest,
            ]
        )
        if created.returncode != 0:
            return fail(
                "environment",
                _simple("unclassified", (created.stderr or created.stdout).strip()[:300]),
                check_exit_code=0,
                check_log=check_log,
                port=port,
            )
        try:
            return self._probe_started(key, gateway, name, port, profiles, check_log, started)
        finally:
            self.docker.run(["rm", "-f", name])

    def _probe_started(
        self,
        key: str,
        gateway: Gateway,
        name: str,
        port: int,
        profiles: list[ClientProfile],
        check_log: str,
        started: float,
    ) -> ConfigRun:
        deadline = time.monotonic() + self.timeout
        ready = False
        while time.monotonic() < deadline:
            state = self.docker.run(
                ["inspect", "-f", "{{.State.Status}} {{.State.ExitCode}}", name]
            ).stdout.split()
            if not state or state[0] != "running":
                break
            probe = self._client_probe(name, port, [])
            if "CONNECTED(" in probe.stdout + probe.stderr:
                ready = True
                break
            time.sleep(0.3)

        logs = self.docker.run(["logs", name])
        gateway_log = self._write("logs", f"{key}.gateway.log", logs.stdout + logs.stderr)
        duration = round(time.monotonic() - started, 3)
        if not ready:
            final = self.docker.run(["inspect", "-f", "{{.State.Status}} {{.State.ExitCode}}", name]).stdout
            exited = "running" not in final
            info = (
                classify_failure(gateway.name, logs.stdout + logs.stderr)
                if exited
                else _simple("port_not_listening", f"container still running; port {port} never answered")
            )
            return ConfigRun(key, StartInfo(False, "start", 0, info, duration, check_log, gateway_log, port))

        run = ConfigRun(key, StartInfo(True, None, 0, None, duration, check_log, gateway_log, port))
        for profile in profiles:
            argv = profile.argv()
            done = self._client_probe(name, port, argv)
            text = done.stdout + done.stderr
            log_path = self._write("clients", f"{key}.{profile.name}.txt", text)
            outcome = parse_s_client(profile.name, text, profile.offers_pq)
            run.profiles.append(outcome)
            run.profile_logs[profile.name] = log_path
            run.profile_defs[profile.name] = profile
            run.profile_commands[profile.name] = ["docker", "run", "--rm", "s_client", *argv]
            run.profile_exit_codes[profile.name] = done.returncode
        # Re-read the gateway log now that traffic has hit it.
        logs = self.docker.run(["logs", name])
        self._write("logs", f"{key}.gateway.log", logs.stdout + logs.stderr)
        return run

    def run_with_origin(
        self,
        key: str,
        edge_gateway: Gateway,
        edge_image: str,
        edge_entry: ConfigEntry,
        edge_text: str,
        origin: OriginTarget,
        origin_image: str,
        profiles: list[ClientProfile],
        edge_port: int | None = None,
    ) -> ConfigRun:
        """Start an origin, then the edge in the origin's network namespace, then probe the edge.

        Both containers use --network none / a shared namespace with no route out. The origin-leg
        group is read from the origin's log after an HTTP request through the edge. A missing
        group in that log is ORIGIN_LEG_NOT_OBSERVED, never inferred from the origin config.
        """
        started = time.monotonic()
        origin_gateway = get_gateway(origin.gateway)
        origin_entry = ConfigEntry(
            id=f"{edge_entry.id}-origin",
            content_id=f"{origin.gateway}-{origin.sha256[:12]}",
            path=origin.path,
            gateway=origin.gateway,
            sha256=origin.sha256,
            text=origin.text,
            port=origin.port,
        )

        def fail(phase: str, info: FailureInfo, **kw: Any) -> ConfigRun:
            start = StartInfo(
                False, phase, failure=info, duration_s=round(time.monotonic() - started, 3), **kw
            )
            return ConfigRun(key, start)

        origin_started = self._start_checked(
            f"{key}.origin", origin_gateway, origin_image, origin_entry, origin.text
        )
        if isinstance(origin_started, ConfigRun):
            origin_started.key = key
            origin_started.origin_leg = {
                "enabled": True,
                "origin_started": False,
                "reason": "the origin config did not start, so the origin leg was not tested",
            }
            return origin_started
        origin_name, origin_port, origin_check = origin_started

        try:
            ready, origin_log = self._wait_ready(origin_name, origin_port)
            origin_log_path = self._write("logs", f"{key}.origin.log", origin_log)
            if not ready:
                run = fail(
                    "start",
                    _simple("port_not_listening", f"origin port {origin_port} never answered"),
                    check_log=origin_check,
                    gateway_log=origin_log_path,
                    port=origin_port,
                )
                run.origin_leg = {
                    "enabled": True,
                    "origin_started": False,
                    "origin_log": origin_log_path,
                    "reason": "the origin port never answered, so the origin leg was not tested",
                }
                return run

            edge_started = self._start_checked(
                f"{key}.edge",
                edge_gateway,
                edge_image,
                edge_entry,
                edge_text,
                network=f"container:{origin_name}",
                port=edge_port,
            )
            if isinstance(edge_started, ConfigRun):
                edge_started.key = key
                edge_started.origin_leg = {
                    "enabled": True,
                    "origin_started": True,
                    "origin_log": origin_log_path,
                    "reason": "the edge config did not start, so both legs were not tested",
                }
                return edge_started
            edge_name, chosen_edge_port, edge_check = edge_started
            try:
                run = self._probe_started(
                    key, edge_gateway, edge_name, chosen_edge_port, profiles, edge_check, started
                )
                if run.start.started:
                    run.origin_leg = self._observe_origin_leg(
                        key, edge_name, origin_name, chosen_edge_port, origin_port, profiles, run
                    )
                return run
            finally:
                self.docker.run(["rm", "-f", edge_name])
        finally:
            self.docker.run(["rm", "-f", origin_name])

    def _start_checked(
        self,
        key: str,
        gateway: Gateway,
        image: str,
        entry: ConfigEntry,
        text: str,
        network: str = "none",
        port: int | None = None,
    ) -> tuple[str, int, str] | ConfigRun:
        started = time.monotonic()

        def fail(phase: str, info: FailureInfo, **kw: Any) -> ConfigRun:
            start = StartInfo(
                False, phase, failure=info, duration_s=round(time.monotonic() - started, 3), **kw
            )
            return ConfigRun(key, start)

        marker = template_marker(text)
        if marker:
            return fail("precheck", classify_marker(marker))
        chosen = port or entry.port
        ports = [chosen] if chosen else gateway.tls_ports(text)
        if not ports:
            return fail("precheck", _simple("no_tls_listener", "no TLS listener found in the config"))
        if len(set(ports)) > 1:
            return fail("precheck", _simple("ambiguous_tls_port", f"TLS ports found: {sorted(set(ports))}"))
        port = ports[0]

        cfg_dir = self.work / key
        cfg_dir.mkdir(parents=True, exist_ok=True)
        cfg_file = cfg_dir / ("config" + entry.path.suffix)
        cfg_file.write_text(text, encoding="utf-8")
        base = self._container_args(gateway, entry, cfg_file)
        binary, *check_rest = gateway.check_cmd()
        check = self.docker.run(
            [
                "run",
                "--rm",
                "--network",
                "none",
                "--user",
                "root",
                *base,
                "--entrypoint",
                binary,
                image,
                *check_rest,
            ]
        )
        check_text = check.stdout + check.stderr
        check_log = self._write("logs", f"{key}.check.log", check_text)
        if check.returncode != 0:
            return fail(
                "check",
                classify_failure(gateway.name, check_text),
                check_exit_code=check.returncode,
                check_log=check_log,
                port=port,
            )

        name = f"pqgh-{uuid.uuid4().hex[:10]}"
        run_binary, *run_rest = gateway.run_cmd(text)
        created = self.docker.run(
            [
                "run",
                "-d",
                "--name",
                name,
                "--network",
                network,
                "--user",
                "root",
                *base,
                "--entrypoint",
                run_binary,
                image,
                *run_rest,
            ]
        )
        if created.returncode != 0:
            return fail(
                "environment",
                _simple("unclassified", (created.stderr or created.stdout).strip()[:300]),
                check_exit_code=0,
                check_log=check_log,
                port=port,
            )
        return name, port, check_log

    def _wait_ready(self, name: str, port: int) -> tuple[bool, str]:
        deadline = time.monotonic() + self.timeout
        ready = False
        while time.monotonic() < deadline:
            state = self.docker.run(
                ["inspect", "-f", "{{.State.Status}} {{.State.ExitCode}}", name]
            ).stdout.split()
            if not state or state[0] != "running":
                break
            probe = self._client_probe(name, port, [])
            if "CONNECTED(" in probe.stdout + probe.stderr:
                ready = True
                break
            time.sleep(0.3)
        logs = self.docker.run(["logs", name])
        return ready, logs.stdout + logs.stderr

    def _observe_origin_leg(
        self,
        key: str,
        edge_name: str,
        origin_name: str,
        edge_port: int,
        origin_port: int,
        profiles: list[ClientProfile],
        run: ConfigRun,
    ) -> dict[str, Any]:
        talker = next((p for p in profiles if p.name == "browser-like"), profiles[0] if profiles else None)
        http_ok = False
        http_log = None
        before = self.docker.run(["logs", origin_name])
        before_out, before_err = before.stdout, before.stderr
        before_text = before_out + before_err
        before_group = parse_origin_log(before_text)["group"]
        if talker is not None:
            done = self._client_probe(edge_name, edge_port, talker.argv(), request=HTTP_GET)
            http_text = done.stdout + done.stderr
            http_log = self._write("clients", f"{key}.origin-http.txt", http_text)
            http_ok = http_reached_client(http_text)

        origin_text = before_text
        parsed: dict[str, str | None] = {"protocol": None, "group": None}
        deadline = time.monotonic() + min(self.timeout, 5)
        while True:
            origin_logs = self.docker.run(["logs", origin_name])
            origin_text = origin_logs.stdout + origin_logs.stderr
            # stdout and stderr are snapshotted separately: docker logs can interleave them
            # differently between two reads, so a concatenated prefix is not reliable.
            delta = origin_log_delta(before_out, origin_logs.stdout) + origin_log_delta(
                before_err, origin_logs.stderr
            )
            parsed = parse_origin_log(delta)
            if parsed["group"] is None and before_group is None:
                # nginx writes the first group line only after the proxied request. If that
                # first line is visible now, it was not a readiness leftover.
                appeared = parse_origin_log(origin_text)
                if appeared["group"] is not None:
                    parsed = appeared
            if parsed["group"] is not None or time.monotonic() >= deadline:
                break
            time.sleep(0.2)
        origin_log = self._write("logs", f"{key}.origin.log", origin_text)

        direct = None
        if talker is not None:
            probe = self._client_probe(origin_name, origin_port, talker.argv())
            direct_text = probe.stdout + probe.stderr
            direct_path = self._write("clients", f"{key}.origin-direct.txt", direct_text)
            outcome = parse_s_client("origin-direct", direct_text, talker.offers_pq)
            direct = {
                "handshake_ok": outcome.handshake_ok,
                "negotiated_group": outcome.negotiated_group,
                "tls_version": outcome.tls_version,
                "client_log": direct_path,
                "note": (
                    "direct handshake from the shared namespace to the origin with the same client "
                    "profile; this is not the edge-to-origin ClientHello"
                ),
            }

        client = next((p for p in run.profiles if p.profile == "browser-like"), None)
        if client is None and run.profiles:
            client = run.profiles[0]
        client_group = client.negotiated_group if client and client.handshake_ok else None
        client_hybrid = bool(client and client.hybrid_used)
        origin_group = parsed["group"]
        observed = origin_group is not None
        return {
            "enabled": True,
            "origin_started": True,
            "origin_port": origin_port,
            "origin_log": origin_log,
            "http_log": http_log,
            "http_through_edge": http_ok,
            "source": "origin_access_log" if observed else None,
            "origin_protocol": parsed["protocol"],
            "origin_group": origin_group,
            "origin_hybrid": origin_hybrid(origin_group) if observed else None,
            "client_profile": client.profile if client else None,
            "client_group": client_group,
            "client_hybrid": client_hybrid,
            "split": bool(client_hybrid and observed and not origin_hybrid(origin_group)),
            "direct_origin_probe": direct,
            "reason": (
                f"origin log reported {parsed['protocol']} {origin_group} after the request through the edge"
                if observed
                else (
                    "the origin log gained no negotiated group after the request through the edge; "
                    "earlier readiness lines were ignored; the origin config was not used as a substitute"
                )
            ),
        }


def _simple(category: str, summary: str) -> FailureInfo:
    from pq_gateway_harness.docker.classify import HINTS

    return FailureInfo(category, summary, HINTS[category])


def classify_marker(marker: str) -> FailureInfo:
    return _simple("unrendered_template", f"file contains {marker}")
