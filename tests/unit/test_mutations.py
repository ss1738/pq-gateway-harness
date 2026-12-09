import pytest

from pq_gateway_harness.gateways.registry import get_gateway
from pq_gateway_harness.mutations.catalog import MUTATIONS, get_mutations
from pq_gateway_harness.tls.parse import ProbeOutcome

NGINX = """events {}
http {
    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;
    server { listen 8443 ssl;
      ssl_certificate /etc/pqgh/site.crt;
      ssl_certificate_key /etc/pqgh/site.key; }
}
"""
NGINX_DEFAULTS = (
    "events {}\nhttp {\n    server { listen 8443 ssl;\n ssl_certificate /a;\n ssl_certificate_key /b; }\n}\n"
)
HAPROXY = """global
    ssl-default-bind-curves X25519MLKEM768:X25519:P-256
defaults
    mode http
frontend f
    bind :8443 ssl crt /etc/pqgh/site.pem curves X25519MLKEM768:X25519
"""


def apply(name: str, gateway: str, text: str):  # type: ignore[no-untyped-def]
    return MUTATIONS[name].apply(get_gateway(gateway), text)


def test_original_text_is_never_modified() -> None:
    before = NGINX
    apply("hybrid-removal", "nginx", NGINX)
    assert before == NGINX


def test_hybrid_removal_nginx_keeps_classical_groups() -> None:
    out = apply("hybrid-removal", "nginx", NGINX)
    assert out.applied and out.text
    assert "ssl_ecdh_curve X25519:prime256v1;" in out.text
    assert "MLKEM" not in out.text
    assert "-    ssl_ecdh_curve X25519MLKEM768" in out.diff


def test_hybrid_removal_haproxy_covers_default_and_bind_level_lists() -> None:
    out = apply("hybrid-removal", "haproxy", HAPROXY)
    assert out.text and "MLKEM" not in out.text
    assert "curves X25519\n" in out.text and "ssl-default-bind-curves X25519:P-256" in out.text


def test_hybrid_removal_inserts_a_classical_list_when_none_exists() -> None:
    out = apply("hybrid-removal", "nginx", NGINX_DEFAULTS)
    assert out.applied and out.text and "ssl_ecdh_curve X25519:prime256v1:secp384r1;" in out.text


def test_hybrid_removal_on_a_list_without_pq_does_nothing() -> None:
    out = apply("hybrid-removal", "nginx", NGINX.replace("X25519MLKEM768:", ""))
    assert not out.applied and "no PQ group to remove" in out.note


def test_classical_first_moves_pq_last() -> None:
    out = apply("classical-first", "nginx", NGINX)
    assert out.text and "ssl_ecdh_curve X25519:prime256v1:X25519MLKEM768;" in out.text


def test_no_classical_fallback_leaves_only_pq() -> None:
    out = apply("no-classical-fallback", "nginx", NGINX)
    assert out.text and "ssl_ecdh_curve X25519MLKEM768;" in out.text


def test_no_tls13() -> None:
    n = apply("no-tls13", "nginx", NGINX)
    assert n.text and "ssl_protocols TLSv1.2;" in n.text
    h = apply("no-tls13", "haproxy", HAPROXY)
    assert h.text and "ssl-max-ver TLSv1.2" in h.text
    again = apply("no-tls13", "haproxy", h.text)
    assert not again.applied  # idempotent: no second ssl-max-ver


def test_invalid_group_breaks_the_name() -> None:
    out = apply("invalid-group", "nginx", NGINX)
    assert out.text and "X25519MLKEM_INVALID" in out.text and "X25519MLKEM768" not in out.text
    assert MUTATIONS["invalid-group"].breaks_config


def test_remove_cert_and_unsupported_directive() -> None:
    n = apply("remove-cert", "nginx", NGINX)
    assert n.text and "ssl_certificate /etc/pqgh/site.crt" not in n.text and "ssl_certificate_key" in n.text
    h = apply("remove-cert", "haproxy", HAPROXY)
    assert h.text and "crt /etc/pqgh/site.pem" not in h.text
    u = apply("unsupported-directive", "haproxy", HAPROXY)
    assert u.text and "pqgh-unsupported-keyword" in u.text


def test_nginx_without_http_block_cannot_take_an_insertion() -> None:
    assert not apply("unsupported-directive", "nginx", "events {}\n").applied


def test_hybrid_removal_detection_rule() -> None:
    def p(name: str, ok: bool, group: str | None, hybrid: bool) -> ProbeOutcome:
        return ProbeOutcome(name, ok, "TLSv1.3" if ok else None, negotiated_group=group, hybrid_used=hybrid)

    m = MUTATIONS["hybrid-removal"]
    base = [
        p("browser-like", True, "X25519MLKEM768", True),
        p("classical-only", True, "X25519", False),
    ]
    lost = [p("browser-like", True, "X25519", False), p("classical-only", True, "X25519", False)]
    same = [
        p("browser-like", True, "X25519MLKEM768", True),
        p("classical-only", True, "X25519", False),
    ]
    assert m.detect(base, lost).detected
    assert not m.detect(base, same).detected
    assert not m.detect([p("browser-like", True, "X25519", False)], lost).detected  # nothing to lose


def test_get_mutations() -> None:
    assert [m.id for m in get_mutations(["hybrid-removal", "hybrid-removal"])] == ["hybrid-removal"]
    assert len(get_mutations(["all"])) == len(MUTATIONS)
    with pytest.raises(ValueError):
        get_mutations(["nope"])


def test_brief_aliases_resolve_to_canonical_ids() -> None:
    pairs = {
        "pq-group-reorder": "classical-first",
        "fallback-removal": "no-classical-fallback",
        "tls13-removal": "no-tls13",
        "hybrid-removal": "hybrid-removal",
    }
    for alias, canonical in pairs.items():
        assert [m.id for m in get_mutations([alias])] == [canonical]
    assert [m.id for m in get_mutations(["pq-group-reorder", "classical-first"])] == ["classical-first"]
    with pytest.raises(ValueError, match="aliases"):
        get_mutations(["nope"])


# ---- shadowing: a change must reach the setting that is actually in force ----------------

NGINX_TWO_SCOPES = """events {}
http {
    ssl_ecdh_curve X25519:prime256v1;
    server { listen 8443 ssl;
      ssl_certificate /a; ssl_certificate_key /b;
      ssl_ecdh_curve X25519:secp384r1; }
}
"""


def test_invalid_group_goes_into_every_existing_list_even_without_a_pq_group() -> None:
    out = apply("invalid-group", "nginx", NGINX_TWO_SCOPES)
    assert out.applied and out.text
    lists = [ln for ln in out.text.splitlines() if "ssl_ecdh_curve" in ln]
    assert len(lists) == 2 and all("X25519MLKEM_INVALID:" in ln for ln in lists)  # both scopes, no new insert
    assert out.text.count("ssl_ecdh_curve") == 2


def test_invalid_group_replaces_the_pq_group_where_there_is_one_and_prepends_elsewhere() -> None:
    text = NGINX.replace("server {", "server { ssl_ecdh_curve X25519;", 1)
    out = apply("invalid-group", "nginx", text)
    assert out.text
    assert "ssl_ecdh_curve X25519MLKEM_INVALID:X25519:prime256v1;" in out.text
    assert "ssl_ecdh_curve X25519MLKEM_INVALID:X25519;" in out.text


def test_invalid_group_covers_haproxy_global_and_bind_curves() -> None:
    out = apply("invalid-group", "haproxy", HAPROXY.replace("X25519MLKEM768", "P-384"))
    assert out.text and out.text.count("X25519MLKEM_INVALID") == 2


def test_no_tls13_replaces_an_existing_haproxy_ssl_max_ver() -> None:
    text = "global\ndefaults\n    mode http\nfrontend f\n    bind :8443 ssl crt /p.pem ssl-max-ver TLSv1.3\n"
    out = apply("no-tls13", "haproxy", text)
    assert out.applied and out.text and "ssl-max-ver TLSv1.2" in out.text and "TLSv1.3" not in out.text


def test_shadow_reasons_are_reported_for_overriding_ssl_conf_command() -> None:
    override = NGINX.replace("server {", "server { ssl_conf_command Groups X25519MLKEM768:X25519;", 1)
    nginx = get_gateway("nginx")
    for mid in ("hybrid-removal", "classical-first", "no-classical-fallback"):
        out = apply(mid, "nginx", override)
        assert out.text
        reason = MUTATIONS[mid].shadow_reason(nginx, override, out.text)
        assert reason and "ssl_conf_command Groups" in reason, mid
        assert MUTATIONS[mid].shadow_reason(nginx, NGINX, apply(mid, "nginx", NGINX).text or "") is None, mid
    proto = NGINX.replace("server {", "server { ssl_conf_command MaxProtocol TLSv1.3;", 1)
    out = apply("no-tls13", "nginx", proto)
    assert out.text and "MaxProtocol" in (MUTATIONS["no-tls13"].shadow_reason(nginx, proto, out.text) or "")


def test_invalid_group_is_not_shadowed_by_ssl_conf_command() -> None:
    """Measured: nginx still rejects the invalid name, because ssl_ecdh_curve is parsed first."""
    override = NGINX.replace("server {", "server { ssl_conf_command Groups X25519;", 1)
    out = apply("invalid-group", "nginx", override)
    assert (
        out.text
        and MUTATIONS["invalid-group"].shadow_reason(get_gateway("nginx"), override, out.text) is None
    )


def test_remove_cert_reports_that_another_certificate_remains() -> None:
    two = NGINX.replace(
        "ssl_certificate_key /etc/pqgh/site.key;", "ssl_certificate_key /k; ssl_certificate /second.crt;"
    )
    out = apply("remove-cert", "nginx", two)
    assert out.text and "another certificate" in (
        MUTATIONS["remove-cert"].shadow_reason(get_gateway("nginx"), two, out.text) or ""
    )
    one = apply("remove-cert", "nginx", NGINX)
    assert one.text and MUTATIONS["remove-cert"].shadow_reason(get_gateway("nginx"), NGINX, one.text) is None
