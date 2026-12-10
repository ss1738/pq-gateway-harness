#!/usr/bin/env python3
"""Run the experiments described in docs/experiments/ and save every raw output.

    python3 tools/run_experiments.py versions|exp1|exp2|exp3|exp4 [--only NAME]

Every gateway container runs with --network none; clients join the gateway's network namespace. Nothing here
writes a conclusion: the experiment files in docs/experiments/ are written from the saved output.
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from pq_gateway_harness.clients.spec import ClientProfile, parse_profile  # noqa: E402
from pq_gateway_harness.tls.parse import canonical_group, parse_s_client  # noqa: E402

EVIDENCE = ROOT / "docs" / "experiments" / "evidence"
CLIENT = "pqgh-client:0.1"
LOCK = json.loads((ROOT / "images.lock.json").read_text())
SOURCE_IMAGES = {"3.5.5": "pqexp-openssl:3.5.5-upstream", "3.5.6": "pqexp-openssl:3.5.6-upstream"}
PROFILES = {
    p.stem: parse_profile(yaml.safe_load(p.read_text()), p.name)
    for p in sorted((ROOT / "docs/experiments/profiles").glob("*.yaml"))
}


def run(args: list[str], timeout: int = 90, text_in: str | None = None) -> subprocess.CompletedProcess[str]:
    return subprocess.run(args, capture_output=True, text=True, timeout=timeout, input=text_in)


def docker(*args: str, timeout: int = 90, text_in: str | None = None) -> subprocess.CompletedProcess[str]:
    return run(["docker", *args], timeout, text_in)


def make_certs(directory: Path) -> None:
    script = (
        "openssl req -x509 -newkey rsa:2048 -nodes -days 30 -subj /CN=app.test -keyout /c/site.key "
        "-out /c/site.crt 2>/dev/null && cat /c/site.crt /c/site.key > /c/site.pem && chmod 644 /c/*"
    )
    done = docker("run", "--rm", "--network", "none", "-v", f"{directory}:/c", "--entrypoint", "sh", CLIENT, "-c", script)
    if done.returncode != 0:
        raise SystemExit(f"certificate generation failed: {done.stderr}")


# ---- servers ---------------------------------------------------------------------------------------------

NGINX = """\
worker_processes 1;
pid /tmp/nginx.pid;
error_log /dev/stderr info;
events { worker_connections 64; }
http {
    log_format x '$ssl_protocol $ssl_curve $ssl_cipher';
    access_log /dev/stdout x;
    server {
        listen 8443 ssl;
        server_name app.test;
        ssl_certificate /etc/pqgh/site.crt;
        ssl_certificate_key /etc/pqgh/site.key;
        ssl_protocols TLSv1.2 TLSv1.3;
%(groups)s        return 200 "ok\\n";
    }
}
"""
HAPROXY = """\
global
%(groups)sdefaults
    mode http
    timeout connect 5s
    timeout client 5s
    timeout server 5s
frontend tls_in
    bind :8443 ssl crt /etc/pqgh/site.pem
    http-request return status 200 content-type text/plain string ok
"""


def server_spec(kind: str, groups: str | None) -> dict[str, Any]:
    """How to start one server. `groups` is the group-list string, or None for 'say nothing'."""
    if kind == "nginx":
        line = f"        ssl_ecdh_curve {groups};\n" if groups else ""
        return {"image": LOCK["nginx"], "cfg": NGINX % {"groups": line}, "mount": "/etc/nginx/nginx.conf", "cmd": []}
    if kind == "haproxy":
        line = f"    ssl-default-bind-curves {groups}\n" if groups else ""
        return {"image": LOCK["haproxy"], "cfg": HAPROXY % {"groups": line}, "mount": "/usr/local/etc/haproxy/haproxy.cfg", "cmd": []}
    if kind.startswith("sserver-"):
        version = kind.split("-", 1)[1]
        cmd = ["s_server", "-accept", "8443", "-cert", "/etc/pqgh/site.crt", "-key", "/etc/pqgh/site.key", "-tls1_3", "-www"]
        if groups:
            cmd += ["-groups", groups]
        return {"image": SOURCE_IMAGES[version], "cfg": " ".join(cmd) + "\n", "mount": None, "cmd": cmd}
    raise ValueError(kind)


class Server:
    def __init__(self, name: str, kind: str, groups: str | None, certs: Path, workdir: Path,
                 extra: list[str] | None = None, spec: dict[str, Any] | None = None,
                 network: str = "none", port: int = 8443) -> None:
        self.name, self.kind, self.groups = name, kind, groups
        self.network, self.port = network, port
        self.spec = spec or server_spec(kind, groups)
        self.cfg_path = workdir / f"{name}.cfg"
        self.cfg_path.write_text(self.spec["cfg"])
        self.certs, self.extra = certs, extra or []

    def start(self) -> str | None:
        """Start and wait for the listener. Returns None on success, else a reason."""
        docker("rm", "-f", self.name)
        args = ["run", "-d", "--name", self.name, "--network", self.network, "-v", f"{self.certs}:/etc/pqgh:ro", *self.extra]
        if self.spec["mount"]:
            args += ["-v", f"{self.cfg_path}:{self.spec['mount']}:ro"]
        args += [self.spec["image"], *self.spec["cmd"]]
        done = docker(*args)
        if done.returncode != 0:
            return f"docker run failed: {done.stderr.strip()[:300]}"
        for _ in range(40):
            state = docker("inspect", "-f", "{{.State.Running}}", self.name).stdout.strip()
            if state != "true":
                return "container exited: " + self.logs().strip()[-400:]
            probe = client_run(self.name, ["-min_protocol", "TLSv1.3", "-max_protocol", "TLSv1.3"], trace=False, port=self.port)
            if "CONNECTED(" in probe.stdout + probe.stderr:
                return None
            time.sleep(0.5)
        return "never listened: " + self.logs().strip()[-400:]

    def logs(self) -> str:
        done = docker("logs", self.name)
        return done.stdout + done.stderr

    def stop(self) -> None:
        docker("rm", "-f", self.name)


def client_run(container: str, profile_argv: list[str], trace: bool = True, port: int = 8443,
               mounts: list[str] | None = None, extra: list[str] | None = None,
               stdin: str = "", alpn: str = "h2,http/1.1") -> subprocess.CompletedProcess[str]:
    args = ["run", "--rm", "-i", "--network", f"container:{container}"]
    for m in mounts or []:
        args += ["-v", m]
    args += [CLIENT, "s_client", "-connect", f"127.0.0.1:{port}", "-servername", "app.test", "-alpn", alpn]
    if trace:
        args.append("-trace")
    args += [*profile_argv, *(extra or [])]
    done = docker(*args, timeout=60, text_in=stdin)
    done.args = ["docker", *args]  # type: ignore[assignment]
    return done


def summarise(profile: ClientProfile, text: str) -> dict[str, Any]:
    out = parse_s_client(profile.id, text, offers_pq=profile.offers_pq)
    want_groups = [canonical_group(g) for g in profile.groups]
    want_shares = [canonical_group(g) for g in profile.key_shares]
    return {
        "offer_verified": out.client_offered_groups == want_groups and out.client_key_shares == want_shares,
        "client_supported_groups_in_first_hello": out.client_offered_groups,
        "client_key_shares_in_first_hello": out.client_key_shares,
        "handshake_ok": out.handshake_ok,
        "tls_version": out.tls_version,
        "hello_retry_request": out.hello_retry_request,
        "hrr_selected_group": out.hrr_selected_group,
        "final_server_hello_group": out.server_hello_group,
        "negotiated_group_reported_by_client": out.negotiated_group,
        "hybrid_used": out.hybrid_used,
        "error": out.error,
    }


def probe(srv: Server, profile: ClientProfile, folder: Path, label: str) -> dict[str, Any]:
    done = client_run(srv.name, profile.argv())
    text = done.stdout + done.stderr
    (folder / f"{label}.client-trace.txt").write_text(text)
    row = summarise(profile, text)
    row["client_command"] = " ".join(done.args)  # type: ignore[arg-type]
    return row


# ---- experiments --------------------------------------------------------------------------------------------

def sweep(exp: str, scenarios: dict[str, str | None], kinds: list[str], profile_ids: list[str], only: str | None) -> None:
    folder = EVIDENCE / exp
    folder.mkdir(parents=True, exist_ok=True)
    rows = []
    with tempfile.TemporaryDirectory() as tmp:
        certs = Path(tmp) / "certs"
        certs.mkdir()
        make_certs(certs)
        for kind in kinds:
            for scen, groups in scenarios.items():
                for pid in profile_ids:
                    label = f"{kind}__{scen}__{pid}"
                    if only and only not in label:
                        continue
                    srv = Server(f"exp-{exp}-{kind}", kind, groups, certs, Path(tmp))
                    (folder / f"{kind}__{scen}.config.txt").write_text(srv.spec["cfg"])
                    problem = srv.start()
                    row: dict[str, Any] = {"server": kind, "scenario": scen, "server_group_list": groups, "profile": pid}
                    if problem:
                        row["server_start_failed"] = problem
                    else:
                        row.update(probe(srv, PROFILES[pid], folder, label))
                    (folder / f"{kind}__{scen}.server.log").write_text(srv.logs())
                    srv.stop()
                    rows.append(row)
                    print(f"{label}: " + (row.get("server_start_failed", "")[:60] or
                          f"hrr={row['hello_retry_request']} group={row['negotiated_group_reported_by_client']} verified={row['offer_verified']}"))
    (folder / "results.json").write_text(json.dumps(rows, indent=2) + "\n")


def exp1(only: str | None) -> None:
    scenarios = {
        "no-list": None,
        "DEFAULT": "DEFAULT",
        "flat-list": "X25519MLKEM768:X25519",
        "explicit-tuples": "X25519MLKEM768/X25519",
    }
    kinds = ["nginx", "haproxy", "sserver-3.5.5", "sserver-3.5.6"]
    sweep("exp1", scenarios, kinds, ["hybrid-deferred", "hybrid-eager"], only)


def exp2(only: str | None) -> None:
    sweep("exp2", {"default": None}, ["nginx", "haproxy", "sserver-3.5.5", "sserver-3.5.6"], ["hybrid-deferred", "hybrid-eager"], only)


# ---- experiment 3: resumption ---------------------------------------------------------------------------------

# Keeps the connection open until the response arrives, so the server's NewSessionTicket is read.
REQUEST = "GET / HTTP/1.1\r\nHost: app.test\r\nConnection: close\r\n\r\n"


def hello_extensions(text: str) -> list[dict[str, Any]]:
    """For each ClientHello / ServerHello in a trace: its extension names and any NamedGroup entries."""
    heads = list(re.finditer(r"^    (ClientHello|ServerHello|NewSessionTicket|EncryptedExtensions), Length=\d+", text, re.M))
    out = []
    for i, m in enumerate(heads):
        end = heads[i + 1].start() if i + 1 < len(heads) else len(text)
        region = text[m.start():end]
        entry: dict[str, Any] = {"message": m.group(1)}
        if m.group(1) in ("ClientHello", "ServerHello"):
            entry["extensions"] = re.findall(r"extension_type=(\w+)\(\d+\)", region)
            entry["key_share_groups"] = re.findall(r"NamedGroup:\s*(\S+)", region)
            entry["hello_retry_request"] = "gmt_unix_time=0xCF21AD74" in region
        out.append(entry)
    return out


def summarise_resumption(text: str) -> dict[str, Any]:
    new_line = re.search(r"^(New|Reused), (\S+), Cipher is (\S+)", text, re.M)
    return {
        "session_line": new_line.group(0) if new_line else None,
        "reused": bool(new_line and new_line.group(1) == "Reused"),
        "protocol": new_line.group(2).rstrip(",") if new_line else None,
        "negotiated_tls13_group_line": (re.search(r"Negotiated TLS1\.3 group:\s*(\S+)", text) or [None, None])[1],
        "messages": hello_extensions(text),
        "new_session_tickets_received": len(re.findall(r"^    NewSessionTicket, Length=", text, re.M)),
    }


def exp3(only: str | None) -> None:
    folder = EVIDENCE / "exp3"
    folder.mkdir(parents=True, exist_ok=True)
    rows = []
    profile = PROFILES["hybrid-eager"]
    with tempfile.TemporaryDirectory() as tmp:
        certs = Path(tmp) / "certs"
        certs.mkdir()
        make_certs(certs)
        for kind in ["nginx", "haproxy"]:
            if only and only not in kind:
                continue
            sess = Path(tmp) / f"sess-{kind}"
            sess.mkdir()
            sess.chmod(0o777)
            srv = Server(f"exp-exp3-{kind}", kind, None, certs, Path(tmp))
            problem = srv.start()
            row: dict[str, Any] = {"server": kind, "profile": profile.id}
            if problem:
                row["server_start_failed"] = problem
                rows.append(row)
                continue
            mount = [f"{sess}:/sess"]
            for step, extra in (("full", ["-sess_out", "/sess/s.pem"]), ("resumed", ["-sess_in", "/sess/s.pem"])):
                done = client_run(srv.name, profile.argv(), mounts=mount, extra=[*extra, "-ign_eof"], stdin=REQUEST, alpn="http/1.1")
                text = done.stdout + done.stderr
                (folder / f"{kind}__{step}.client-trace.txt").write_text(text)
                info = summarise_resumption(text)
                info.update(summarise(profile, text))
                info["client_command"] = " ".join(done.args)  # type: ignore[arg-type]
                info["session_file_bytes"] = (sess / "s.pem").stat().st_size if (sess / "s.pem").exists() else None
                row[step] = info
                print(f"{kind} {step}: {info['session_line']} group_line={info['negotiated_tls13_group_line']} "
                      f"hrr={info['hello_retry_request']} session_file={info['session_file_bytes']}")
            (folder / f"{kind}.server.log").write_text(srv.logs())
            srv.stop()
            rows.append(row)
    (folder / "results.json").write_text(json.dumps(rows, indent=2) + "\n")


# ---- experiment 4: hybrid at the edge, classical at the origin --------------------------------------------------

ORIGIN = """\
worker_processes 1;
pid /tmp/nginx.pid;
error_log /dev/stderr info;
events { worker_connections 64; }
http {
    log_format x 'origin-leg protocol=$ssl_protocol group=$ssl_curve cipher=$ssl_cipher';
    access_log /dev/stdout x;
    server {
        listen 9443 ssl;
        server_name origin.test;
        ssl_certificate /etc/pqgh/site.crt;
        ssl_certificate_key /etc/pqgh/site.key;
        ssl_protocols TLSv1.3;
%(groups)s        return 200 "origin\\n";
    }
}
"""
EDGE_NGINX = """\
worker_processes 1;
pid /tmp/nginx.pid;
error_log /dev/stderr info;
events { worker_connections 64; }
http {
    log_format x 'edge-leg protocol=$ssl_protocol group=$ssl_curve cipher=$ssl_cipher';
    access_log /dev/stdout x;
    server {
        listen 8443 ssl;
        server_name app.test;
        ssl_certificate /etc/pqgh/site.crt;
        ssl_certificate_key /etc/pqgh/site.key;
        ssl_protocols TLSv1.3;
        ssl_ecdh_curve X25519MLKEM768:X25519;
        location / {
            proxy_pass https://127.0.0.1:9443;
            proxy_ssl_verify off;
        }
    }
}
"""
EDGE_HAPROXY = """\
global
    ssl-default-bind-curves X25519MLKEM768:X25519
defaults
    mode http
    timeout connect 5s
    timeout client 5s
    timeout server 5s
frontend tls_in
    bind :8443 ssl crt /etc/pqgh/site.pem
    default_backend origin
backend origin
    server o 127.0.0.1:9443 ssl verify none
"""


def exp4(only: str | None) -> None:
    folder = EVIDENCE / "exp4"
    folder.mkdir(parents=True, exist_ok=True)
    rows = []
    profile = PROFILES["hybrid-eager"]
    origins = {"origin-classical-only": "        ssl_ecdh_curve X25519;\n", "origin-hybrid-control": ""}
    edges = {"edge-nginx": (LOCK["nginx"], EDGE_NGINX, "/etc/nginx/nginx.conf"),
             "edge-haproxy": (LOCK["haproxy"], EDGE_HAPROXY, "/usr/local/etc/haproxy/haproxy.cfg")}
    with tempfile.TemporaryDirectory() as tmp:
        certs = Path(tmp) / "certs"
        certs.mkdir()
        make_certs(certs)
        for oname, ogroups in origins.items():
            for ename, (eimage, etext, emount) in edges.items():
                label = f"{ename}__{oname}"
                if only and only not in label:
                    continue
                ospec = {"image": LOCK["nginx"], "cfg": ORIGIN % {"groups": ogroups}, "mount": "/etc/nginx/nginx.conf", "cmd": []}
                espec = {"image": eimage, "cfg": etext, "mount": emount, "cmd": []}
                origin = Server("exp-exp4-origin", "nginx", None, certs, Path(tmp), spec=ospec, port=9443)
                (folder / f"{oname}.origin-config.txt").write_text(ospec["cfg"])
                (folder / f"{ename}.edge-config.txt").write_text(etext)
                row: dict[str, Any] = {"edge": ename, "origin": oname, "client_profile": profile.id}
                problem = origin.start()
                if problem:
                    row["origin_start_failed"] = problem
                    origin.stop()
                    rows.append(row)
                    continue
                # the edge shares the origin's network namespace, so 127.0.0.1:9443 reaches it and nothing else does
                edge = Server("exp-exp4-edge", "nginx", None, certs, Path(tmp), spec=espec,
                              network="container:exp-exp4-origin")
                problem = edge.start()
                if problem:
                    row["edge_start_failed"] = problem
                else:
                    done = client_run(edge.name, profile.argv(), extra=["-ign_eof"], stdin=REQUEST, alpn="http/1.1")
                    text = done.stdout + done.stderr
                    (folder / f"{label}.client-trace.txt").write_text(text)
                    row["response_reached_client"] = re.findall(r"^(HTTP/1\.1 \d+[^\n]*|origin)\r?$", text, re.M)
                    row["edge_leg_seen_by_client"] = summarise(profile, text)
                    row["client_command"] = " ".join(done.args)  # type: ignore[arg-type]
                    time.sleep(1)
                row["edge_log_access_lines"] = [ln for ln in edge.logs().splitlines() if "edge-leg" in ln]
                row["origin_log_access_lines"] = [ln for ln in origin.logs().splitlines() if "origin-leg" in ln]
                (folder / f"{label}.edge.log").write_text(edge.logs())
                (folder / f"{label}.origin.log").write_text(origin.logs())
                edge.stop()
                origin.stop()
                rows.append(row)
                leg = row.get("edge_leg_seen_by_client", {})
                print(f"{label}: client sees {leg.get('negotiated_group_reported_by_client')}; "
                      f"edge log {row['edge_log_access_lines']}; origin log {row['origin_log_access_lines']}")
    (folder / "results.json").write_text(json.dumps(rows, indent=2) + "\n")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("what", choices=["exp1", "exp2", "exp3", "exp4"])
    ap.add_argument("--only")
    a = ap.parse_args()
    {"exp1": exp1, "exp2": exp2, "exp3": exp3, "exp4": exp4}[a.what](a.only)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
