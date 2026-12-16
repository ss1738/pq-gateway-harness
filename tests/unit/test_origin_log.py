from pq_gateway_harness.tls.origin_log import (
    http_reached_client,
    http_status,
    origin_hybrid,
    origin_log_delta,
    parse_origin_log,
)


def test_nginx_origin_log_line_is_parsed() -> None:
    parsed = parse_origin_log("origin-leg protocol=TLSv1.3 group=X25519 cipher=TLS_AES_256_GCM_SHA384\n")
    assert parsed == {"protocol": "TLSv1.3", "group": "X25519"}
    assert origin_hybrid(parsed["group"]) is False


def test_haproxy_ssl_fc_curve_line_is_parsed() -> None:
    parsed = parse_origin_log(
        "origin-leg protocol=TLSv1.3 group=X25519MLKEM768 cipher=TLS_AES_256_GCM_SHA384\n"
    )
    assert parsed["group"] == "X25519MLKEM768"
    assert origin_hybrid(parsed["group"]) is True


def test_later_lines_win_and_a_line_without_a_group_is_not_invented() -> None:
    text = (
        "origin-leg protocol=TLSv1.3 group=X25519MLKEM768\n"
        "notice: started\n"
        "origin-leg protocol=TLSv1.3 group=X25519\n"
    )
    assert parse_origin_log(text)["group"] == "X25519"
    assert parse_origin_log("nginx: configuration ok\n") == {"protocol": None, "group": None}


def test_ssl_curve_and_protocol_pair_are_accepted() -> None:
    assert parse_origin_log("ssl_curve=prime256v1 ssl_protocol=TLSv1.3\n")["group"] == "secp256r1"
    assert parse_origin_log("handshake TLSv1.3 X25519MLKEM768\n")["group"] == "X25519MLKEM768"


def test_only_log_lines_after_the_snapshot_are_the_origin_leg() -> None:
    before = "origin-leg protocol=TLSv1.3 group=X25519MLKEM768 cipher=TLS_AES_256_GCM_SHA384\n"
    after = before
    assert parse_origin_log(origin_log_delta(before, after))["group"] is None
    after = before + "origin-leg protocol=TLSv1.3 group=X25519 cipher=TLS_AES_256_GCM_SHA384\n"
    assert parse_origin_log(origin_log_delta(before, after))["group"] == "X25519"


def test_an_unrelated_log_rewrite_is_not_treated_as_a_new_origin_line() -> None:
    assert origin_log_delta("old\n", "completely different\n") == ""


def test_stdout_and_stderr_deltas_are_taken_separately() -> None:
    before_out = ""
    before_err = "nginx: start worker process\n"
    after_out = "origin-leg protocol=TLSv1.3 group=X25519 cipher=TLS_AES_256_GCM_SHA384\n"
    after_err = before_err
    delta = origin_log_delta(before_out, after_out) + origin_log_delta(before_err, after_err)
    assert parse_origin_log(delta)["group"] == "X25519"


def test_http_success_requires_a_2xx_status_line() -> None:
    glued = "TLS session ticket lifetime hint: 300 (sHTTP/1.1 200 OK\norigin\n"
    assert http_status(glued) == 200 and http_reached_client(glued)
    assert http_status("CONNECTED(00000003)\nok\norigin\n") is None
    assert not http_reached_client("CONNECTED(00000003)\nok\norigin\n")
    assert not http_reached_client("HTTP/1.1 502 Bad Gateway\n")
