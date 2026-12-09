import pytest

from pq_gateway_harness.docker.classify import CATEGORIES, HINTS, classify_failure

CASES = [
    (
        "nginx",
        'nginx: [emerg] unknown directive "pqgh_x" in /etc/nginx/nginx.conf:8',
        "unknown_directive",
    ),
    (
        "nginx",
        'nginx: [emerg] unknown directive "brotli_static" in /etc/nginx/nginx.conf:8',
        "unsupported_module",
    ),
    (
        "nginx",
        'nginx: [emerg] open() "/etc/nginx/snippets/a.conf" failed (2: No such file or directory) in x:3',
        "missing_include",
    ),
    (
        "nginx",
        'nginx: [emerg] open() "/etc/nginx/lua/a.lua" failed (2: No such file or directory)',
        "missing_lua",
    ),
    (
        "nginx",
        'nginx: [emerg] cannot load certificate "/etc/x.crt": BIO_new_file() failed (SSL: error:80000002:No such file)',
        "missing_certificate",
    ),
    (
        "nginx",
        'nginx: [emerg] BIO_new_file("/etc/nginx/dhparam.pem") failed (SSL: No such file)',
        "missing_dhparam",
    ),
    (
        "nginx",
        'nginx: [emerg] host not found in upstream "app:8000" in /etc/nginx/nginx.conf:9',
        "unresolved_upstream",
    ),
    (
        "nginx",
        'nginx: [emerg] SSL_CTX_set1_curves_list("X25519MLKEM768:X25519") failed (SSL: group cannot be set)',
        "tls_library_limitation",
    ),
    (
        "nginx",
        'nginx: [emerg] getpwnam("www-data") failed in /etc/nginx/nginx.conf:1',
        "missing_runtime_user",
    ),
    (
        "nginx",
        "nginx: [emerg] bind() to 0.0.0.0:80 failed (98: Address already in use)",
        "bind_conflict",
    ),
    (
        "haproxy",
        "[ALERT] (7) : parsing [/c.cfg:4] : unknown keyword 'ssl-default-server-curves' in 'global' section",
        "unknown_directive",
    ),
    (
        "haproxy",
        "[ALERT] (7) : parsing [/c.cfg:28] : errorfile : error opening file '/etc/haproxy/errors/400.http'",
        "missing_errorfile",
    ),
    (
        "haproxy",
        "[ALERT] (1) : Binding [/c.cfg:3] for frontend GLOBAL: protocol unix_stream: cannot bind UNIX socket (No such file or directory) [/run/haproxy/admin.sock]",
        "unix_socket_runtime_dir",
    ),
    (
        "haproxy",
        "[ALERT] (7) : parsing [/c.cfg:15] : error in Lua file 'auth.lua': cannot open lua file",
        "missing_lua",
    ),
    ("haproxy", "[ALERT] (7) : could not resolve address 'caddy'.", "unresolved_upstream"),
    (
        "haproxy",
        "[ALERT] (7) : parsing [/c.cfg:7] : cannot find user id for 'haproxy'",
        "missing_runtime_user",
    ),
    (
        "haproxy",
        "[ALERT] (7) : config : ssl-provider qatprovider: unknown provider",
        "unsupported_module",
    ),
    (
        "haproxy",
        "[ALERT] (7) : parsing [/c.cfg:18] : 'ssl-dh-param-file': unable to load '/x.pem'",
        "missing_dhparam",
    ),
]


@pytest.mark.parametrize(("gateway", "text", "expected"), CASES)
def test_classification(gateway: str, text: str, expected: str) -> None:
    info = classify_failure(gateway, text)
    assert info.category == expected
    assert info.summary  # the original line is always kept
    assert info.hint


def test_unknown_text_is_unclassified_not_hidden() -> None:
    info = classify_failure("nginx", "something entirely unexpected happened")
    assert info.category == "unclassified"
    assert "unexpected" in info.summary


def test_every_category_has_a_hint() -> None:
    assert set(CATEGORIES) == set(HINTS)
