from pathlib import Path
from typing import Any

import pytest

from pq_gateway_harness.clients.profiles import DEFAULT_PROFILES, PROFILES, load_profiles
from pq_gateway_harness.clients.spec import ProfileError, parse_profile


def doc(**over: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "schema_version": 1, "id": "my-client", "version": 1, "description": "d",
        "tls_versions": ["TLS1.3"], "groups": ["X25519MLKEM768", "X25519"],
    }  # fmt: skip
    base.update(over)
    return base


def test_builtin_profiles_match_the_documented_offers() -> None:
    # The default matrix is the five general-purpose profiles; the group probes and the two policy
    # offers are built in but are only run when asked for (--client-profile, or by a --policy).
    assert set(PROFILES) - set(DEFAULT_PROFILES) == {
        "kex-x25519mlkem768", "kex-secp256r1mlkem768", "kex-secp384r1mlkem1024", "kex-mlkem1024",
        "fips-hybrid-offer", "cnsa-kex-offer", "hybrid-deferred",
    }  # fmt: skip
    assert set(DEFAULT_PROFILES) <= set(PROFILES)
    b = PROFILES["browser-like"]
    assert (b.tls_versions, b.groups, b.key_shares) == (
        ("TLS1.3",), ("X25519MLKEM768", "X25519", "P-256", "P-384"), ("X25519MLKEM768", "X25519"),
    )  # fmt: skip
    assert PROFILES["pq-only"].groups == ("X25519MLKEM768",)
    assert PROFILES["classical-only"].groups == ("X25519", "P-256", "P-384")
    assert PROFILES["tls12-only"].tls_versions == ("TLS1.2",)
    assert PROFILES["tls12-only"].groups == ("X25519", "P-256")


def test_pq_only_is_distinguishable_from_hybrid_plus_fallback() -> None:
    assert PROFILES["pq-only"].offers_pq and PROFILES["browser-like"].offers_pq
    assert PROFILES["pq-only"].offer()["groups"] != PROFILES["browser-like"].offer()["groups"]
    assert not PROFILES["classical-only"].offers_pq and not PROFILES["tls12-only"].offers_pq


def test_argv_is_generated_from_the_declaration() -> None:
    assert PROFILES["browser-like"].argv() == [
        "-min_protocol", "TLSv1.3", "-max_protocol", "TLSv1.3",
        "-groups", "*X25519MLKEM768:*X25519:P-256:P-384", "-alpn", "http/1.1",
    ]  # fmt: skip
    assert PROFILES["tls12-only"].argv()[:4] == ["-min_protocol", "TLSv1.2", "-max_protocol", "TLSv1.2"]
    assert "*" not in " ".join(PROFILES["tls12-only"].argv())  # key shares are a TLS 1.3 notion


def test_offer_serialization_is_exact_and_complete() -> None:
    offer = PROFILES["browser-like"].offer()
    assert offer["profile_id"] == "browser-like" and offer["profile_version"] == 1
    assert offer["source"] == "generated-profile" and offer["tls_versions"] == ["TLSv1.3"]
    assert offer["groups"] == ["X25519MLKEM768", "X25519", "P-256", "P-384"]  # order preserved
    assert offer["key_shares"] == ["X25519MLKEM768", "X25519"]
    assert offer["argv"] == PROFILES["browser-like"].argv()
    assert PROFILES["tls12-only"].offer()["key_shares"] == []


def test_default_key_share_is_the_first_group() -> None:
    assert parse_profile(doc()).key_shares == ("X25519MLKEM768",)


@pytest.mark.parametrize(
    ("change", "message"),
    [
        ({"schema_version": 2}, "schema_version"),
        ({"id": "Bad_ID"}, "kebab-case"),
        ({"version": 0}, "version"),
        ({"description": " "}, "description"),
        ({"tls_versions": []}, "tls_versions"),
        ({"tls_versions": ["TLS1.1"]}, "tls_versions"),
        ({"tls_versions": ["TLS1.3", "TLS1.3"]}, "duplicates"),
        ({"groups": []}, "must list groups"),
        ({"groups": ["X25519", "X25519"]}, "duplicates"),
        ({"groups": ["X25519:P-256"]}, "invalid entries"),
        ({"groups": ["*X25519"]}, "invalid entries"),
        ({"key_shares": ["P-384"]}, "not in groups"),
        ({"source": "recorded-clienthello"}, "not implemented"),
        ({"source": "wild"}, "source"),
        ({"server_name": "bad host"}, "server_name"),
        ({"surprise": 1}, "unknown keys"),
    ],
)
def test_invalid_profiles_are_rejected_with_a_specific_message(change: dict[str, Any], message: str) -> None:
    with pytest.raises(ProfileError, match=message):
        parse_profile(doc(**change))


def test_profile_must_be_a_mapping() -> None:
    with pytest.raises(ProfileError, match="mapping"):
        parse_profile(["x"])


def test_adding_a_profile_needs_only_a_yaml_file(tmp_path: Path) -> None:
    (tmp_path / "x.yaml").write_text(
        "schema_version: 1\nid: p256-only\nversion: 3\ndescription: P-256 only\n"
        "tls_versions: [TLS1.3, TLS1.2]\ngroups: [P-256]\n"
    )
    reg = load_profiles([tmp_path])
    p = reg["p256-only"]
    assert p.version == 3 and p.argv()[:4] == ["-min_protocol", "TLSv1.2", "-max_protocol", "TLSv1.3"]
    assert "p256-only" not in PROFILES  # the built-in registry is untouched


def test_user_profiles_cannot_shadow_builtin_ones(tmp_path: Path) -> None:
    (tmp_path / "x.yaml").write_text(
        "schema_version: 1\nid: browser-like\nversion: 1\ndescription: x\ntls_versions: [TLS1.3]\ngroups: [X25519]\n"
    )
    with pytest.raises(ProfileError, match="already defined"):
        load_profiles([tmp_path])


def test_broken_yaml_and_missing_directory_are_reported(tmp_path: Path) -> None:
    (tmp_path / "bad.yaml").write_text("id: [unclosed")
    with pytest.raises(ProfileError, match="not valid YAML"):
        load_profiles([tmp_path])
    with pytest.raises(ProfileError, match="not found"):
        load_profiles([tmp_path / "missing"])
