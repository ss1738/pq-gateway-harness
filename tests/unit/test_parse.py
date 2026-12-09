from pathlib import Path

from pq_gateway_harness.tls.parse import canonical_group, is_hybrid_group, parse_s_client

FIX = Path(__file__).parent.parent / "fixtures"


def load(name: str) -> str:
    return (FIX / f"s_client_{name}.txt").read_text()


def test_browser_like_hybrid_handshake() -> None:
    out = parse_s_client("browser-like", load("browser"), offers_pq=True)
    assert out.handshake_ok and out.tls_version == "TLSv1.3"
    assert out.negotiated_group == "X25519MLKEM768"
    assert out.server_hello_group == "X25519MLKEM768"
    assert out.hybrid_used and not out.classical_fallback
    assert out.client_offered_groups == ["X25519MLKEM768", "X25519", "secp256r1", "secp384r1"]
    assert out.client_key_shares == ["X25519MLKEM768", "X25519"]
    assert out.alpn == "http/1.1"
    assert out.certificate_chain == ["0: subject=CN=app.test issuer=CN=app.test"]


def test_classical_client_is_not_hybrid() -> None:
    out = parse_s_client("classical-only", load("classical"), offers_pq=False)
    assert out.handshake_ok and out.negotiated_group == "X25519"
    assert not out.hybrid_used and not out.classical_fallback


def test_pq_offering_client_that_lands_on_classical_is_a_fallback() -> None:
    out = parse_s_client("browser-like", load("classical"), offers_pq=True)
    assert out.classical_fallback and not out.hybrid_used


def test_tls12_group_comes_from_peer_temp_key() -> None:
    out = parse_s_client("tls12-only", load("tls12"), offers_pq=False)
    assert out.tls_version == "TLSv1.2" and out.negotiated_group == "X25519"
    assert out.server_hello_group is None


def test_alert_means_no_negotiated_group() -> None:
    out = parse_s_client("classical-only", load("alert"), offers_pq=False)
    assert not out.handshake_ok and out.alert == 40
    assert out.negotiated_group is None  # the library prints '<NULL>'; that is not a group
    assert out.error and "handshake failure" in out.error


def test_group_names_are_canonicalised() -> None:
    assert canonical_group("prime256v1") == "secp256r1"
    assert canonical_group("ecdh_x25519") == "X25519"
    assert canonical_group("x25519mlkem768") == "X25519MLKEM768"
    assert canonical_group(None) is None
    assert is_hybrid_group("X25519MLKEM768") and is_hybrid_group("X25519Kyber768Draft00")
    assert not is_hybrid_group("X25519")
