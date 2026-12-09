"""Client profiles. Each one is a real OpenSSL s_client invocation, not a simulation."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class ClientProfile:
    name: str
    description: str
    args: tuple[str, ...]  # extra openssl s_client arguments
    offers_pq: bool  # does this client offer a PQ group at all
    offered_groups: tuple[str, ...]  # what we intend to offer (the trace records what was sent)
    tls_versions: tuple[str, ...]

    def argv(self) -> list[str]:
        return list(self.args)


PROFILES: dict[str, ClientProfile] = {
    p.name: p
    for p in (
        ClientProfile(
            "pq-only",
            "TLS 1.3, offers only X25519MLKEM768.",
            ("-tls1_3", "-groups", "X25519MLKEM768"),
            True,
            ("X25519MLKEM768",),
            ("TLSv1.3",),
        ),
        ClientProfile(
            "browser-like",
            "Offers X25519MLKEM768 first with a key share, then X25519, P-256, P-384.",
            ("-groups", "*X25519MLKEM768:*X25519:P-256:P-384"),
            True,
            ("X25519MLKEM768", "X25519", "P-256", "P-384"),
            ("TLSv1.2", "TLSv1.3"),
        ),
        ClientProfile(
            "classical-only",
            "Offers X25519, P-256, P-384 and no post-quantum group.",
            ("-groups", "X25519:P-256:P-384"),
            False,
            ("X25519", "P-256", "P-384"),
            ("TLSv1.2", "TLSv1.3"),
        ),
        ClientProfile(
            "tls12-only",
            "TLS 1.2 only, default groups.",
            ("-tls1_2",),
            False,
            (),
            ("TLSv1.2",),
        ),
        ClientProfile(
            "legacy",
            "Conservative: TLS 1.2, P-256/P-384 only, one ECDHE-RSA AES-GCM cipher.",
            ("-tls1_2", "-groups", "P-256:P-384", "-cipher", "ECDHE-RSA-AES128-GCM-SHA256"),
            False,
            ("P-256", "P-384"),
            ("TLSv1.2",),
        ),
    )
}

DEFAULT_PROFILES = ["pq-only", "browser-like", "classical-only", "tls12-only", "legacy"]


def get_profile(name: str) -> ClientProfile:
    try:
        return PROFILES[name]
    except KeyError:
        raise ValueError(f"unknown client profile {name!r}; known: {', '.join(PROFILES)}") from None
