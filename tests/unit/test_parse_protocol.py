"""The negotiated protocol comes from the `Protocol :` line, not the cipher's introduction version.
Real trace lines from docs/experiments/evidence/exp9/surprise-sslv3/three-repeats.txt (TLS 1.2, AES256-SHA)."""

from pq_gateway_harness.tls.parse import parse_s_client

TRACE = """CONNECTED(00000003)
New, SSLv3, Cipher is AES256-SHA
Protocol: TLSv1.2
    Protocol  : TLSv1.2
    Cipher    : AES256-SHA
"""


def test_a_tls12_handshake_with_an_sslv3_era_cipher_is_reported_as_tls12() -> None:
    out = parse_s_client("tls12-only", TRACE, offers_pq=False)
    assert out.handshake_ok and out.tls_version == "TLSv1.2" and out.cipher == "AES256-SHA"


def test_without_a_protocol_line_the_old_field_is_the_fallback() -> None:
    out = parse_s_client("p", "New, TLSv1.3, Cipher is TLS_AES_256_GCM_SHA384\n", offers_pq=False)
    assert out.tls_version == "TLSv1.3"
