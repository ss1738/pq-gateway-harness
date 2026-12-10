"""Parse `openssl s_client -trace` output into a structured outcome."""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass, field
from typing import Any

# Map the many spellings OpenSSL uses onto one canonical name per group.
CANONICAL = {
    "x25519": "X25519",
    "ecdh_x25519": "X25519",
    "x448": "X448",
    "ecdh_x448": "X448",
    "prime256v1": "secp256r1",
    "secp256r1": "secp256r1",
    "p-256": "secp256r1",
    "ecdh_secp256r1": "secp256r1",
    "secp384r1": "secp384r1",
    "p-384": "secp384r1",
    "ecdh_secp384r1": "secp384r1",
    "secp521r1": "secp521r1",
    "p-521": "secp521r1",
    "ecdh_secp521r1": "secp521r1",
    "x25519mlkem768": "X25519MLKEM768",
    "mlkem512": "MLKEM512",
    "mlkem768": "MLKEM768",
    "mlkem1024": "MLKEM1024",
    "secp256r1mlkem768": "SecP256r1MLKEM768",
    "secp384r1mlkem1024": "SecP384r1MLKEM1024",
}


def canonical_group(name: str | None) -> str | None:
    if not name:
        return None
    return CANONICAL.get(name.strip().lower(), name.strip())


def is_hybrid_group(name: str | None) -> bool:
    return bool(name) and any(m in str(name).lower() for m in ("mlkem", "kyber"))


@dataclass
class ProbeOutcome:
    profile: str
    handshake_ok: bool
    tls_version: str | None = None
    cipher: str | None = None
    negotiated_group: str | None = None  # client library's own report
    server_hello_group: str | None = None  # key_share in the ServerHello (server's selection)
    hybrid_used: bool = False
    classical_fallback: bool = False  # offered a PQ group, but the handshake used a classical one
    alert: int | None = None
    error: str | None = None
    alpn: str | None = None
    client_offered_groups: list[str] = field(default_factory=list)
    client_key_shares: list[str] = field(default_factory=list)
    certificate_chain: list[str] = field(default_factory=list)
    connected: bool = False
    offers_pq: bool = False  # does the profile offer a PQ group (a property of the profile)
    client_offered_versions: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    hello_retry_request: bool = False  # the server asked for a second ClientHello (RFC 8446 section 4.1.4)
    hrr_selected_group: str | None = None  # the group the HelloRetryRequest asked for
    client_hello_bytes: int | None = (
        None  # the first ClientHello as sent: record header + handshake header + body
    )

    def signature(self) -> tuple[Any, ...]:
        """What a behavioural comparison looks at."""
        return (self.handshake_ok, self.tls_version, self.negotiated_group, self.hybrid_used)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _named_groups(block: str) -> list[str]:
    return [m.group(1) for m in re.finditer(r"NamedGroup:\s*(\S+)", block)]


def _listed_groups(block: str) -> list[str]:
    """Entries of a supported_groups list: lines like 'secp256r1 (P-256) (23)'."""
    return [m.group(1) for m in re.finditer(r"^\s+(\S+)(?: \([^)]*\))* \(\d+\)\s*$", block, re.M)]


def _extension_block(text: str, extension: str, start: int, end: int | None = None) -> str:
    """Text of one extension (from its header to the next extension header) within a message."""
    region = text[start:end]
    match = re.search(rf"extension_type={extension}\(\d+\)", region)
    if not match:
        return ""
    after = region[match.end() :]
    nxt = re.search(r"extension_type=", after)
    return after[: nxt.start()] if nxt else after


# RFC 8446 section 4.1.3: a ServerHello whose random is SHA-256("HelloRetryRequest") is a HelloRetryRequest.
# `openssl s_client -trace` prints it under the name "ServerHello" and splits the random into two lines.
_HRR_TIME = "gmt_unix_time=0xCF21AD74"
_HRR_BYTES = "E59A6111BE1D8C021E65B891C2A211167ABB8C5E079E09E2C8A8339C"


def server_hello_messages(text: str) -> list[tuple[int, int | None, bool]]:
    """(start, end, is_hello_retry_request) for each ServerHello-shaped message in a trace."""
    starts = [m.start() for m in re.finditer(r"ServerHello, Length=", text)]
    out = []
    for i, start in enumerate(starts):
        end = starts[i + 1] if i + 1 < len(starts) else None
        region = text[start:end]
        out.append((start, end, _HRR_TIME in region and _HRR_BYTES in region.upper()))
    return out


def _offered_versions(text: str, client_hello: int, end: int | None) -> list[str]:
    """TLS versions in the ClientHello: supported_versions if present, else client_version."""
    block = _extension_block(text, "supported_versions", client_hello, end)
    versions = [f"TLSv{m.group(1)}" for m in re.finditer(r"^\s+TLS (1\.\d) \(\d+\)\s*$", block, re.M)]
    if versions:
        return sorted(versions)
    legacy = re.search(r"client_version=0x\d+ \(TLS (1\.\d)\)", text[client_hello:end])
    return [f"TLSv{legacy.group(1)}"] if legacy else []


def parse_s_client(profile: str, text: str, offers_pq: bool) -> ProbeOutcome:
    out = ProbeOutcome(profile=profile, handshake_ok=False, offers_pq=offers_pq)
    out.connected = "CONNECTED(" in text

    cipher = re.search(r"New,\s*(\S+),\s*Cipher is\s*(\S+)", text)
    if cipher and cipher.group(2) != "(NONE)":
        out.handshake_ok = True
        out.cipher = cipher.group(2)
        # The "New," field is the protocol the cipher was introduced in ("SSLv3" for AES256-SHA), not the one
        # negotiated. The "Protocol :" line is the negotiated one; the old field is only a fallback.
        negotiated = re.search(r"^\s*Protocol\s*:\s*((?:TLS|SSL|DTLS)v\S+)", text, re.M)
        out.tls_version = negotiated.group(1) if negotiated else cipher.group(1).rstrip(",")

    group = re.search(r"Negotiated TLS1\.3 group:\s*(\S+)", text)
    temp = re.search(r"(?:Peer|Server) Temp Key:\s*([^\n]+)", text)
    if not out.handshake_ok:
        group = temp = None  # a failed handshake negotiated nothing, whatever the library prints
    if group:
        out.negotiated_group = canonical_group(group.group(1))
    elif temp:
        parts = [p.strip() for p in temp.group(1).split(",")]
        name = parts[1] if parts[0].upper() == "ECDH" and len(parts) > 1 else parts[0]
        out.negotiated_group = canonical_group(name)

    client_hello = text.find("ClientHello")
    server_hello = text.find("ServerHello")
    sized = re.search(r"ClientHello, Length=(\d+)", text)
    if sized:  # +9: 5-byte record header + 4-byte handshake header (matched the capture in 60 of 60 cells)
        out.client_hello_bytes = int(sized.group(1)) + 9
    if client_hello != -1:
        end = server_hello if server_hello > client_hello else None
        out.client_offered_groups = [
            canonical_group(g) or g
            for g in _listed_groups(_extension_block(text, "supported_groups", client_hello, end))
        ]
        out.client_key_shares = [
            canonical_group(g) or g
            for g in _named_groups(_extension_block(text, "key_share", client_hello, end))
        ]
        out.client_offered_versions = _offered_versions(text, client_hello, end)
    if server_hello != -1:
        hellos = server_hello_messages(text)
        for start, end, is_hrr in hellos:
            share = _named_groups(_extension_block(text, "key_share", start, end))
            if is_hrr:
                out.hello_retry_request = True
                out.hrr_selected_group = canonical_group(share[0]) if share else None
            elif share:
                out.server_hello_group = canonical_group(share[0])  # the last real ServerHello wins
        if not hellos:  # a trace format without the length suffix: keep the old behaviour
            share = _named_groups(_extension_block(text, "key_share", server_hello))
            if share:
                out.server_hello_group = canonical_group(share[0])

    alert = re.search(r"SSL alert number (\d+)", text)
    if alert:
        out.alert = int(alert.group(1))
    err = re.search(r"error:[0-9A-F]+:[^:]*:[^:]*:([^\n:]+(?::[^\n:]+)?)", text)
    if err and not out.handshake_ok:
        out.error = err.group(1).strip()[:200]

    alpn = re.search(r"ALPN protocol:\s*(\S+)", text)
    out.alpn = alpn.group(1) if alpn else None

    for subject in re.finditer(r"^\s*(\d+)\s+s:(.+)\n\s*i:(.+)$", text, re.M):
        out.certificate_chain.append(
            f"{subject.group(1)}: subject={subject.group(2).strip()} issuer={subject.group(3).strip()}"
        )

    out.hybrid_used = out.handshake_ok and (
        is_hybrid_group(out.negotiated_group) or is_hybrid_group(out.server_hello_group)
    )
    out.classical_fallback = out.handshake_ok and offers_pq and not out.hybrid_used
    if (
        out.handshake_ok
        and out.tls_version == "TLSv1.3"
        and out.negotiated_group
        and out.server_hello_group
        and out.negotiated_group != out.server_hello_group
    ):
        out.notes.append(
            f"client library reports {out.negotiated_group} but the ServerHello key_share is "
            f"{out.server_hello_group}"
        )
    return out
