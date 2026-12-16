from pathlib import Path

import pytest

from pq_gateway_harness.config.discovery import DiscoveryError, discover
from pq_gateway_harness.config.project import Settings

NGINX = "events {}\nhttp { server { listen 8443 ssl; } }\n"
HAPROXY = "global\n  log stdout\nfrontend f\n  bind :8443 ssl crt /x.pem\n"


def test_directory_discovery_skips_fragments_and_infers_gateways(tmp_path: Path) -> None:
    (tmp_path / "a.conf").write_text(NGINX)
    (tmp_path / "b.cfg").write_text(HAPROXY)
    (tmp_path / "fragment.conf").write_text("ssl_protocols TLSv1.3;\n")
    entries = discover([tmp_path])
    assert {(e.path.name, e.gateway) for e in entries} == {
        ("a.conf", "nginx"),
        ("b.cfg", "haproxy"),
    }
    for e in entries:
        assert e.id == e.content_id == f"{e.gateway}-{e.sha256[:12]}"


def test_id_is_stable_and_follows_content(tmp_path: Path) -> None:
    f = tmp_path / "a.conf"
    f.write_text(NGINX)
    first = discover([f])[0].id
    assert discover([f])[0].id == first
    f.write_text(NGINX + "# changed\n")
    assert discover([f])[0].id != first


def test_manifest_overrides_and_resolves_relative_paths(tmp_path: Path) -> None:
    (tmp_path / "sub").mkdir()
    (tmp_path / "sub" / "x.conf").write_text("anything")
    (tmp_path / "manifest.yaml").write_text(
        "configs:\n  - id: mine\n    path: sub/x.conf\n    gateway: nginx\n    source: synthetic\n"
        "    license: CC0-1.0\n    port: 9443\n    add_hosts: [backend]\n    tmpfs: [/run/x]\n"
    )
    [entry] = discover([tmp_path])
    assert (entry.id, entry.gateway, entry.port, entry.license) == (
        "mine",
        "nginx",
        9443,
        "CC0-1.0",
    )
    assert entry.add_hosts == ("backend",) and entry.tmpfs == ("/run/x",)
    assert entry.content_id.startswith("nginx-")


def test_manifest_errors_are_specific(tmp_path: Path) -> None:
    (tmp_path / "manifest.yaml").write_text("configs:\n  - path: missing.conf\n")
    with pytest.raises(DiscoveryError, match="path not found"):
        discover([tmp_path])
    (tmp_path / "manifest.yaml").write_text("configs: []\n")
    with pytest.raises(DiscoveryError, match="non-empty"):
        discover([tmp_path])


def test_duplicate_ids_are_rejected(tmp_path: Path) -> None:
    (tmp_path / "a.conf").write_text("x")
    (tmp_path / "manifest.yaml").write_text(
        "configs:\n  - {id: same, path: a.conf, gateway: nginx}\n  - {id: same, path: a.conf, gateway: nginx}\n"
    )
    with pytest.raises(DiscoveryError, match="duplicate"):
        discover([tmp_path])


def test_manifest_attaches_an_origin_and_does_not_also_run_it_as_an_edge(tmp_path: Path) -> None:
    (tmp_path / "edge.conf").write_text(NGINX)
    (tmp_path / "origin.conf").write_text(NGINX.replace("8443", "9443"))
    (tmp_path / "manifest.yaml").write_text(
        "configs:\n  - id: split\n    path: edge.conf\n    gateway: nginx\n"
        "    origin: {path: origin.conf, gateway: nginx, port: 9443}\n"
    )
    [entry] = discover([tmp_path])
    assert entry.id == "split"
    assert entry.origin is not None
    assert entry.origin.gateway == "nginx" and entry.origin.port == 9443
    assert entry.origin.path.name == "origin.conf"


def test_origin_without_a_path_is_an_error(tmp_path: Path) -> None:
    (tmp_path / "edge.conf").write_text(NGINX)
    (tmp_path / "manifest.yaml").write_text(
        "configs:\n  - path: edge.conf\n    gateway: nginx\n    origin: {gateway: nginx}\n"
    )
    with pytest.raises(DiscoveryError, match="origin needs a mapping with a 'path'"):
        discover([tmp_path])


def test_missing_input_is_an_error(tmp_path: Path) -> None:
    with pytest.raises(DiscoveryError):
        discover([tmp_path / "nope"])


def test_project_settings(tmp_path: Path) -> None:
    f = tmp_path / ".pq-gateway-harness.yaml"
    f.write_text(
        "images:\n  nginx: [nginx:1.29]\nclients: [pq-only]\nmutations: [hybrid-removal]\ntimeout_seconds: 30\n"
    )
    s = Settings.load(f)
    assert s.images == {"nginx": ["nginx:1.29"]} and s.timeout_seconds == 30 and s.offline
    f.write_text("telemetry: true\n")
    with pytest.raises(ValueError, match="unknown keys"):
        Settings.load(f)
    assert Settings.load(tmp_path / "absent.yaml").output_dir == "results"
