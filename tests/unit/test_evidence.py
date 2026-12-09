from pathlib import Path

from pq_gateway_harness.clients.profiles import PROFILES
from pq_gateway_harness.tls.evidence import explain, handshake_record, verify_offer
from pq_gateway_harness.tls.parse import ProbeOutcome, parse_s_client

FIX = Path(__file__).parent.parent / "fixtures"


def fixture(name: str, profile: str) -> ProbeOutcome:
    text = (FIX / f"s_client_{name}.txt").read_text()
    return parse_s_client(profile, text, PROFILES[profile].offers_pq)


def outcome(profile: str, ok: bool, group: str | None, *, hybrid: bool = False, alert: int | None = None,
            connected: bool = True) -> ProbeOutcome:  # fmt: skip
    return ProbeOutcome(
        profile, ok, "TLSv1.3" if ok else None, negotiated_group=group if ok else None, hybrid_used=hybrid,
        alert=alert, connected=connected, offers_pq=PROFILES[profile].offers_pq,
    )  # fmt: skip


def test_client_hello_versions_are_parsed_from_the_trace() -> None:
    assert fixture("browser", "browser-like").client_offered_versions == ["TLSv1.2", "TLSv1.3"]
    assert fixture("tls12", "tls12-only").client_offered_versions == ["TLSv1.2"]


def test_offer_verification_catches_a_client_that_sent_something_else() -> None:
    # The browser fixture was captured before the profile was narrowed to TLS 1.3 only, so the
    # ClientHello still carries TLS 1.2 and the check must say so instead of trusting the profile.
    ok, problems = verify_offer(PROFILES["browser-like"], fixture("browser", "browser-like"))
    assert ok is False and any("TLS versions sent" in p for p in problems)
    ok, problems = verify_offer(PROFILES["tls12-only"], fixture("tls12", "tls12-only"))
    assert ok is False and any("groups sent" in p for p in problems)  # default groups, not X25519:P-256


def test_offer_verification_passes_when_the_hello_matches() -> None:
    p = PROFILES["pq-only"]
    hello = ProbeOutcome(
        "pq-only", True, client_offered_groups=["X25519MLKEM768"], client_key_shares=["X25519MLKEM768"],
        client_offered_versions=["TLSv1.3"], connected=True,
    )  # fmt: skip
    assert verify_offer(p, hello) == (True, [])


def test_no_client_hello_means_unverified_not_verified() -> None:
    ok, problems = verify_offer(PROFILES["pq-only"], ProbeOutcome("pq-only", False))
    assert ok is None and "no ClientHello" in problems[0]


def test_hybrid_negotiated_supports_the_hybrid_verdict_and_says_why() -> None:
    text, supports = explain(
        PROFILES["browser-like"], outcome("browser-like", True, "X25519MLKEM768", hybrid=True)
    )
    assert supports == ["PQ_HYBRID_NEGOTIATED"] and "hybrid post-quantum group" in text


def test_hybrid_offered_but_classical_selected() -> None:
    text, supports = explain(PROFILES["browser-like"], outcome("browser-like", True, "X25519"))
    assert supports == ["PQ_HYBRID_NOT_NEGOTIATED"] and "was not selected" in text


def test_pq_only_failure_is_a_clear_failure_with_the_alert() -> None:
    text, supports = explain(PROFILES["pq-only"], outcome("pq-only", False, None, alert=40))
    assert supports == ["PQ_HYBRID_NOT_NEGOTIATED"] and "alert 40" in text and "only" in text


def test_classical_only_results() -> None:
    p = PROFILES["classical-only"]
    assert explain(p, outcome("classical-only", True, "X25519"))[1] == ["CLASSICAL_FALLBACK_PRESERVED"]
    assert explain(p, outcome("classical-only", False, None, alert=40))[1] == [
        "CLASSICAL_FALLBACK_NOT_PRESERVED"
    ]
    unreachable = outcome("classical-only", False, None, connected=False)
    assert explain(p, unreachable)[1] == ["CLASSICAL_FALLBACK_NOT_TESTED"]


def test_tls12_result_is_a_version_observation_not_a_pq_claim() -> None:
    ok_text, ok_supports = explain(PROFILES["tls12-only"], outcome("tls12-only", True, "X25519"))
    assert ok_supports == [] and "TLS 1.2" in ok_text and "nothing about post-quantum" in ok_text
    no_text, no_supports = explain(PROFILES["tls12-only"], outcome("tls12-only", False, None, alert=70))
    assert no_supports == [] and "refused" in no_text and "alert 70" in no_text


def test_a_classical_handshake_never_supports_a_pq_verdict() -> None:
    for name in ("classical-only", "tls12-only"):
        assert "PQ_HYBRID_NEGOTIATED" not in explain(PROFILES[name], outcome(name, True, "X25519"))[1]


def test_handshake_record_contains_offer_observation_and_evidence_paths() -> None:
    rec = handshake_record(
        PROFILES["pq-only"], outcome("pq-only", False, None, alert=40),
        client_log="clients/x.txt", gateway_log="logs/g.log", exit_code=1,
    )  # fmt: skip
    assert rec["client_profile"]["groups"] == ["X25519MLKEM768"]
    assert rec["observed"]["alert"] == 40 and rec["observed"]["handshake_ok"] is False
    assert rec["evidence"] == {
        "client_transcript": "clients/x.txt",
        "gateway_log": "logs/g.log",
        "client_exit_code": 1,
    }
    assert rec["supports"] == ["PQ_HYBRID_NOT_NEGOTIATED"] and rec["explanation"]
