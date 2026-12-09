"""The built-in mutations. See docs/mutations.md."""

from __future__ import annotations

import re

from pq_gateway_harness.gateways.base import Gateway, is_pq_group
from pq_gateway_harness.mutations.base import (
    Detection,
    Mutation,
    MutationOutcome,
    finish,
    group_directive,
    insert_directive,
    transform_group_lists,
)
from pq_gateway_harness.tls.parse import ProbeOutcome

INVALID_GROUP = "X25519MLKEM_INVALID"


class HybridRemoval(Mutation):
    id = "hybrid-removal"
    description = (
        "Remove every PQ/hybrid group from the explicit group lists. If the config sets no "
        "list, insert a classical-only list."
    )

    def apply(self, gateway: Gateway, text: str) -> MutationOutcome:
        def fn(groups: list[str]) -> list[str]:
            kept = [g for g in groups if not is_pq_group(g)]
            return kept or gateway.classical_groups.split(":")

        new, found, changed = transform_group_lists(gateway, text, fn)
        if found and not changed:
            return MutationOutcome(False, None, "the explicit group lists contain no PQ group to remove")
        if found:
            return finish(gateway, self.id, text, new, f"removed PQ groups from {changed} list(s)")
        n, h = group_directive(gateway, gateway.classical_groups)
        return finish(
            gateway,
            self.id,
            text,
            insert_directive(gateway, text, n, h),
            "no explicit group list; inserted a classical-only list",
        )

    def detect(self, baseline: list[ProbeOutcome], mutated: list[ProbeOutcome]) -> Detection:
        by_name = {p.profile: p for p in mutated}
        for before in baseline:
            after = by_name.get(before.profile)
            if before.hybrid_used and after is not None and not after.hybrid_used:
                state = "handshake failed" if not after.handshake_ok else f"used {after.negotiated_group}"
                return Detection(True, f"{before.profile} lost hybrid ({state})")
        return Detection(False, "every client that negotiated hybrid before still does")


class ClassicalFirst(Mutation):
    id = "classical-first"
    description = "Reorder group lists so classical groups come before the PQ group."

    def apply(self, gateway: Gateway, text: str) -> MutationOutcome:
        def fn(groups: list[str]) -> list[str]:
            return [g for g in groups if not is_pq_group(g)] + [g for g in groups if is_pq_group(g)]

        new, found, changed = transform_group_lists(gateway, text, fn)
        if found:
            if not changed:
                return MutationOutcome(False, None, "lists are already classical-first or have no PQ group")
            return finish(gateway, self.id, text, new, f"reordered {changed} list(s)")
        n, h = group_directive(gateway, f"{gateway.classical_groups}:{gateway.pq_group}")
        return finish(
            gateway,
            self.id,
            text,
            insert_directive(gateway, text, n, h),
            "no explicit group list; inserted one with the PQ group last",
        )


class NoClassicalFallback(Mutation):
    id = "no-classical-fallback"
    description = "Leave only the PQ group in the group lists, removing every classical group."

    def apply(self, gateway: Gateway, text: str) -> MutationOutcome:
        def fn(groups: list[str]) -> list[str]:
            return [g for g in groups if is_pq_group(g)] or [gateway.pq_group]

        new, found, changed = transform_group_lists(gateway, text, fn)
        if found:
            if not changed:
                return MutationOutcome(False, None, "lists already contain only PQ groups")
            return finish(gateway, self.id, text, new, f"reduced {changed} list(s) to PQ groups")
        n, h = group_directive(gateway, gateway.pq_group)
        return finish(
            gateway,
            self.id,
            text,
            insert_directive(gateway, text, n, h),
            "no explicit group list; inserted a PQ-only list",
        )


class NoTls13(Mutation):
    id = "no-tls13"
    description = "Cap the protocol at TLS 1.2, which removes TLS 1.3 and with it every PQ group."

    def apply(self, gateway: Gateway, text: str) -> MutationOutcome:
        if gateway.name == "nginx":
            new, count = re.subn(r"^(\s*ssl_protocols\s+)[^;]+;", r"\1TLSv1.2;", text, flags=re.M)
            if count:
                return finish(gateway, self.id, text, new, f"set ssl_protocols to TLSv1.2 ({count}x)")
            return finish(
                gateway,
                self.id,
                text,
                insert_directive(gateway, text, "ssl_protocols TLSv1.2;", ""),
                "no ssl_protocols; inserted TLSv1.2",
            )
        lines = text.splitlines(keepends=True)
        count = 0
        for i, line in enumerate(lines):
            if not re.match(r"^\s*bind\b", line) or "ssl-max-ver" in line:
                continue
            # 'ssl' as a whole token, not the 'ssl' inside 'ssl-min-ver' or 'ssl-default'.
            lines[i], n = re.subn(r"(?<![\w-])ssl(?![\w-])", "ssl ssl-max-ver TLSv1.2", line, count=1)
            count += n
        return finish(
            gateway,
            self.id,
            text,
            "".join(lines) if count else None,
            "added ssl-max-ver TLSv1.2 to bind lines",
        )


class InvalidGroup(Mutation):
    id = "invalid-group"
    description = "Replace the PQ group with an invalid group name."
    breaks_config = True

    def apply(self, gateway: Gateway, text: str) -> MutationOutcome:
        def fn(groups: list[str]) -> list[str]:
            return [INVALID_GROUP if is_pq_group(g) else g for g in groups]

        new, found, changed = transform_group_lists(gateway, text, fn)
        if found and changed:
            return finish(gateway, self.id, text, new, f"replaced the PQ group in {changed} list(s)")
        n, h = group_directive(gateway, f"{INVALID_GROUP}:X25519")
        return finish(
            gateway,
            self.id,
            text,
            insert_directive(gateway, text, n, h),
            "no PQ group in an explicit list; inserted a list with an invalid group",
        )


class RemoveCertificate(Mutation):
    id = "remove-cert"
    description = "Delete the first certificate reference."
    breaks_config = True

    def apply(self, gateway: Gateway, text: str) -> MutationOutcome:
        if gateway.name == "nginx":
            new, count = re.subn(r"^[ \t]*ssl_certificate\s+[^;]+;[^\n]*\n", "", text, count=1, flags=re.M)
        else:
            new, count = re.subn(r"(\bbind\b[^\n]*?)\s+crt\s+\S+", r"\1", text, count=1)
        return finish(gateway, self.id, text, new if count else None, "removed the certificate reference")


class UnsupportedDirective(Mutation):
    id = "unsupported-directive"
    description = "Insert a directive the gateway does not know."
    breaks_config = True

    def apply(self, gateway: Gateway, text: str) -> MutationOutcome:
        return finish(
            gateway,
            self.id,
            text,
            insert_directive(gateway, text, "pqgh_unsupported_directive on;", "pqgh-unsupported-keyword"),
            "inserted an unknown directive",
        )


MUTATIONS: dict[str, Mutation] = {
    m.id: m
    for m in (
        HybridRemoval(),
        ClassicalFirst(),
        NoClassicalFallback(),
        NoTls13(),
        InvalidGroup(),
        RemoveCertificate(),
        UnsupportedDirective(),
    )
}


# Names used in the project brief and docs, mapped to the canonical IDs the results record.
ALIASES: dict[str, str] = {
    "pq-group-reorder": "classical-first",
    "fallback-removal": "no-classical-fallback",
    "tls13-removal": "no-tls13",
}


def get_mutations(names: list[str]) -> list[Mutation]:
    selected: list[Mutation] = []
    for raw in names:
        name = ALIASES.get(raw, raw)
        if name == "all":
            selected += list(MUTATIONS.values())
        elif name in MUTATIONS:
            selected.append(MUTATIONS[name])
        else:
            raise ValueError(
                f"unknown mutation {raw!r}; known: all, {', '.join(MUTATIONS)} "
                f"(aliases: {', '.join(f'{a}={c}' for a, c in ALIASES.items())})"
            )
    unique: dict[str, Mutation] = {}
    for m in selected:
        unique.setdefault(m.id, m)
    return list(unique.values())
