from pathlib import Path

import pytest

from pq_gateway_harness.gateways.base import is_pq_group, template_marker
from pq_gateway_harness.gateways.registry import gateway_of_image, get_gateway, infer_gateway

NGINX = """events {}
http {
  ssl_ecdh_curve X25519MLKEM768:X25519;
  # listen 9999 ssl;
  server { listen 8443 ssl http2; listen [::]:8443 ssl; ssl_certificate /etc/pqgh/site.crt;
    ssl_certificate_key /etc/pqgh/site.key; }
  server { listen 8080; }
}"""
HAPROXY = """global
  ssl-default-bind-curves X25519MLKEM768:X25519
frontend f
  bind :8443 ssl crt /etc/pqgh/site.pem curves X25519
  bind :8080
"""


def test_nginx_ports_and_refs() -> None:
    gw = get_gateway("nginx")
    assert gw.tls_ports(NGINX) == [8443]  # commented listener and plain listener ignored
    assert [r.path for r in gw.cert_refs(NGINX)] == ["/etc/pqgh/site.crt", "/etc/pqgh/site.key"]
    assert gw.group_lists(NGINX) == ["X25519MLKEM768:X25519"]


def test_haproxy_ports_refs_and_lists_are_not_double_counted() -> None:
    gw = get_gateway("haproxy")
    assert gw.tls_ports(HAPROXY) == [8443]
    assert gw.cert_refs(HAPROXY)[0].kind == "pem"
    assert gw.group_lists(HAPROXY) == ["X25519MLKEM768:X25519", "X25519"]


def test_nginx_daemon_directive_is_not_passed_twice() -> None:
    gw = get_gateway("nginx")
    assert gw.run_cmd("daemon off;\nevents{}") == ["nginx"]
    assert gw.run_cmd("events{}") == ["nginx", "-g", "daemon off;"]


def test_gateway_inference(tmp_path: Path) -> None:
    assert infer_gateway(Path("a.cfg"), "anything") == "haproxy"
    assert infer_gateway(Path("a.conf"), NGINX) == "nginx"
    assert infer_gateway(Path("a.conf"), "ssl_protocols TLSv1.3;") is None  # a fragment


def test_image_to_gateway() -> None:
    assert gateway_of_image("nginx:1.29") == ("nginx", "nginx:1.29")
    assert gateway_of_image("haproxy@sha256:abc") == ("haproxy", "haproxy@sha256:abc")
    assert gateway_of_image("haproxy=registry.example/lb:2") == ("haproxy", "registry.example/lb:2")
    with pytest.raises(ValueError):
        gateway_of_image("registry.example/edge:1")


def test_template_markers() -> None:
    assert template_marker("port {{ .Values.port }}")
    assert template_marker("listen ${PORT}")
    assert template_marker("user @CALENDARSERVERUSER@")
    assert template_marker("nbthread %(nbthread)s")
    assert template_marker("listen 8443 ssl;") is None


def test_pq_group_names() -> None:
    assert is_pq_group("X25519MLKEM768") and is_pq_group("SecP256r1MLKEM768")
    assert not is_pq_group("X25519") and not is_pq_group("prime256v1")
