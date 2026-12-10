"""TICKET_KEYS_NOT_PERSISTENT and the ClientHello size field. Expectations come from experiment 8 and 7."""

from pathlib import Path

from pq_gateway_harness.findings import ticket_keys_finding
from pq_gateway_harness.gateways.registry import get_gateway
from pq_gateway_harness.tls.parse import parse_s_client

ROOT = Path(__file__).resolve().parents[2]
NGINX = (ROOT / "configs/synthetic/nginx/nginx-hybrid-explicit.conf").read_text()
HAPROXY = (ROOT / "configs/synthetic/haproxy/haproxy-hybrid-explicit.cfg").read_text()
LIB = {"name": "OpenSSL", "version": "3.5.5", "evidence": "test"}


def test_nginx_tls_without_a_ticket_key_is_a_possible_low_confidence_finding() -> None:
    f = ticket_keys_finding(get_gateway("nginx"), NGINX, LIB)
    assert f is not None
    assert (f["id"], f["state"], f["confidence"], f["cve"]) == (
        "TICKET_KEYS_NOT_PERSISTENT",
        "POSSIBLE",
        "LOW",
        None,
    )
    assert f["configured"] and f["configured"][0]["line"] >= 1


def test_nginx_with_an_explicit_key_or_tickets_off_has_no_finding() -> None:
    gw = get_gateway("nginx")
    keyed = NGINX.replace("ssl_protocols", "ssl_session_ticket_key /etc/k.key;\n    ssl_protocols", 1)
    off = NGINX.replace("ssl_protocols", "ssl_session_tickets off;\n    ssl_protocols", 1)
    assert "ssl_session_ticket_key" in keyed and "ssl_session_tickets off" in off
    assert ticket_keys_finding(gw, keyed, LIB) is None
    assert ticket_keys_finding(gw, off, LIB) is None


def test_a_commented_out_key_does_not_count() -> None:
    commented = NGINX.replace("ssl_protocols", "# ssl_session_ticket_key /etc/k.key;\n    ssl_protocols", 1)
    assert ticket_keys_finding(get_gateway("nginx"), commented, LIB) is not None


def test_haproxy_bind_without_ticket_keys_is_flagged_and_with_them_is_not() -> None:
    gw = get_gateway("haproxy")
    assert ticket_keys_finding(gw, HAPROXY, LIB) is not None
    keyed = HAPROXY.replace("crt ", "tls-ticket-keys /etc/k.keys crt ", 1)
    assert "tls-ticket-keys" in keyed
    assert ticket_keys_finding(gw, keyed, LIB) is None
    assert ticket_keys_finding(gw, HAPROXY.replace("ssl ", "ssl no-tls-tickets ", 1), LIB) is None


def test_a_config_without_tls_has_no_finding() -> None:
    assert (
        ticket_keys_finding(get_gateway("nginx"), "events {}\nhttp { server { listen 80; } }\n", LIB) is None
    )


def test_client_hello_size_is_length_plus_nine() -> None:
    text = "CONNECTED(00000003)\n>>> TLS 1.3, Handshake [length 05a4], ClientHello, Length=1444\n"
    assert parse_s_client("p", text, True).client_hello_bytes == 1453
    assert parse_s_client("p", "CONNECTED(3)\n", True).client_hello_bytes is None


def test_the_message_says_the_group_is_unaffected_and_it_is_not_a_pq_regression() -> None:
    f = ticket_keys_finding(get_gateway("nginx"), NGINX, LIB)
    assert f is not None
    assert "unaffected" in f["reason"] and "not a post-quantum regression" in f["reason"]
