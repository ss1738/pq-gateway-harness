"""Experiment 9: the edits applied to configs that did not start as obtained, in rounds (docs/experiments/09-corpus.md).

Each operation is (kind, old, new). `old`/`new` are short directive fragments of third-party configs; they are
needed to replay the edits. Allowed kinds: path, name, port, include, env (a line the container cannot honour),
structure (events/http wrapper, a closing brace, a `...` placeholder). Never a TLS directive.
A config with no operation in a round is not re-run in that round."""

from __future__ import annotations

SITE = "/etc/pqgh/site.pem"
ROUNDS: dict[str, list[list[tuple[str, str, str]]]] = {
    "s1-nginx-modern": [[("structure", "http {\n", "events {}\nhttp {\n")]],
    "s1-nginx-intermediate": [[("structure", "http {\n", "events {}\nhttp {\n")]],
    "s3-nginx-docs-https": [
        [
            ("structure", "    ...\n", ""),
            ("structure", "server {\n", "events {}\nhttp {\nserver {\n"),
            ("structure", "\n}\n", "\n}\n}\n"),
        ],
        [("path", "www.example.com.crt", "/etc/pqgh/site.crt"), ("path", "www.example.com.key", "/etc/pqgh/site.key")],
    ],
    "s4-haproxy-basic-config-edge": [
        [("path", "name secure ssl crt pub1.pem", f"name secure ssl crt {SITE}"),
         ("path", "name quic ssl crt pub1.pem", f"name quic ssl crt {SITE}")],
        [("env", "\tchroot /var/empty\n", ""), ("env", "\tuser haproxy\n", ""), ("env", "\tgroup haproxy\n", ""), ("env", "\tdaemon\n", "")],
    ],
    "s4-haproxy-keylog-test": [[
        ("name", '"${HAPROXY_KEYLOG_FC_LOG_FMT}"', '"keylog-fc"'),
        ("name", '"${HAPROXY_KEYLOG_BC_LOG_FMT}"', '"keylog-bc"'),
        ("path", 'crt "common.pem"', f"crt {SITE}"),
    ]],
    "s5-q1-1-nginx-ssl-module": [
        [
            ("structure", "\n    ...\n", "\n"),
            ("structure", "\n        ...\n", "\n"),
            ("structure", "    }\n", "    }\n}\n"),
        ],
        [("structure", "http {\n", "events {}\nhttp {\n")],
    ],
    "s5-q2-1-nginx-com-ssl-termination": [
        [("structure", "server {\n", "events {}\nhttp {\nserver {\n"), ("structure", "\n}\n", "\n}\n}\n")],
        [("path", "www.example.com.crt", "/etc/pqgh/site.crt"), ("path", "www.example.com.key", "/etc/pqgh/site.key")],
    ],
    "s5-q3-3-gist-haproxy-ssl-termination": [
        [(("env"), f"  errorfile {c} /etc/haproxy/errors/{c}.http\n", "") for c in (400, 403, 408, 500, 502, 503, 504)],
        [("env", "  chroot /var/lib/haproxy\n", ""), ("env", "  user haproxy\n", ""), ("env", "  group haproxy\n", ""), ("env", "  daemon\n", ""),
         ("env", "  stats socket /run/haproxy/admin.sock mode 660 level admin\n", "")],
    ],
}


def apply(config_id: str, text: str, upto: int) -> tuple[str, list[dict[str, object]]]:
    """Apply rounds 1..upto. Raises if an `old` fragment is not found exactly once."""
    done: list[dict[str, object]] = []
    for number, ops in enumerate(ROUNDS.get(config_id, [])[:upto], start=1):
        for kind, old, new in ops:
            if text.count(old) != 1:
                raise ValueError(f"{config_id} round {number}: {old!r} found {text.count(old)} times")
            text = text.replace(old, new)
            done.append({"round": number, "kind": kind, "old": old.strip(), "new": new.strip()})
    return text, done


def rounds(config_id: str) -> int:
    return len(ROUNDS.get(config_id, []))
