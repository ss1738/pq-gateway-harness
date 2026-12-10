#!/usr/bin/env python3
"""Fail when what the documentation says drifts from what the repository can show.

Checks (each prints PASS/FAIL/SKIP and the run exits 1 if any FAIL):

  register    docs/claims.md is well formed; every MEASURED row names evidence that exists
              (a file, a `file::test_name` that is defined, or a URL); dates are real.
  facts       numbers the docs state (checks, synthetic configs, mutations, profiles, version) match the
              repository.
  demo        the README demo block equals a fresh `make demo` (needs --demo-output FILE).
  banned      compliant / certified / secure / quantum-proof / score appear in the README and in report
              output only inside a disclaimer (a sentence that also says not, never, no, ...).
  network     the harness package imports no network client.

    python3 tools/check_claims.py --demo-output demo.txt [--bundle results/<run-id>]

Without --demo-output the demo check is skipped, not passed.
"""

from __future__ import annotations

import argparse
import ast
import datetime as dt
import json
import re
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

LABELS = ("MEASURED", "INFERRED", "UNVERIFIED")
BANNED = re.compile(r"\b(compliant|certified|secure|quantum-proof|score)\b", re.I)
# A sentence is a disclaimer when it also carries a negation.
NEGATION = re.compile(
    r"\b(not|never|no|none|nothing|cannot|without|neither|nor|isn't|doesn't|don't|won't|n't)\b"
    r"|\bdoes\s+\*\*not\*\*|\*\*not\*\*",
    re.I,
)
NETWORK_MODULES = {
    "socket", "ssl", "http", "urllib", "urllib3", "requests", "httpx", "aiohttp", "ftplib", "smtplib",
    "telnetlib", "xmlrpc", "websockets", "asyncio", "paramiko",
}  # fmt: skip
NUMBER_WORDS = {"one": 1, "two": 2, "three": 3, "four": 4, "five": 5, "six": 6, "seven": 7, "eight": 8,
                "nine": 9, "ten": 10, "eleven": 11, "twelve": 12, "thirteen": 13}  # fmt: skip


class Report:
    def __init__(self) -> None:
        self.lines: list[tuple[str, str, str]] = []

    def add(self, status: str, check: str, detail: str) -> None:
        self.lines.append((status, check, detail))

    def ok(self, check: str, detail: str = "") -> None:
        self.add("PASS", check, detail)

    def fail(self, check: str, detail: str) -> None:
        self.add("FAIL", check, detail)

    def skip(self, check: str, detail: str) -> None:
        self.add("SKIP", check, detail)

    @property
    def failed(self) -> list[tuple[str, str, str]]:
        return [x for x in self.lines if x[0] == "FAIL"]

    def render(self) -> str:
        return "\n".join(f"{s:<5} {c}" + (f": {d}" if d else "") for s, c, d in self.lines)


# ---- the register ------------------------------------------------------------------------------


def parse_register(text: str) -> list[dict[str, str]]:
    rows = []
    for line in text.splitlines():
        if not line.startswith("|") or set(line) <= set("|-: "):
            continue
        cells = [c.strip() for c in line.strip().strip("|").split("|")]
        if cells[0] in ("ID", "") or len(cells) != 6:
            continue
        rows.append(dict(zip(("id", "claim", "source", "label", "evidence", "verified"), cells, strict=True)))
    return rows


def _function_defined(path: Path, name: str) -> bool:
    if not path.is_file():
        return False
    return re.search(rf"^\s*(?:async\s+)?def {re.escape(name)}\b", path.read_text("utf-8"), re.M) is not None


def check_register(root: Path, report: Report, today: dt.date | None = None) -> None:
    today = today or dt.date.today()
    path = root / "docs" / "claims.md"
    if not path.is_file():
        report.fail("register", "docs/claims.md is missing")
        return
    rows = parse_register(path.read_text("utf-8"))
    if not rows:
        report.fail("register", "docs/claims.md has no claim rows")
        return
    problems: list[str] = []
    seen: set[str] = set()
    for r in rows:
        rid = r["id"]
        if rid in seen:
            problems.append(f"{rid}: duplicate id")
        seen.add(rid)
        if r["label"] not in LABELS:
            problems.append(f"{rid}: label {r['label']!r} is not one of {', '.join(LABELS)}")
            continue
        try:
            when = dt.date.fromisoformat(r["verified"])
            if when > today:
                problems.append(f"{rid}: last verified {r['verified']} is in the future")
        except ValueError:
            problems.append(f"{rid}: last verified {r['verified']!r} is not a YYYY-MM-DD date")
        tokens = re.findall(r"`([^`]+)`", r["evidence"])
        if r["label"] == "MEASURED" and not tokens:
            problems.append(f"{rid}: MEASURED but names no evidence (a `path`, `path::test` or URL in backticks)")
        if r["label"] != "MEASURED" and not r["evidence"].strip():
            problems.append(f"{rid}: {r['label']} needs a reason in the evidence column")
        for tok in tokens if r["label"] == "MEASURED" else []:
            if tok.startswith(("http://", "https://")):
                continue
            file, _, func = tok.partition("::")
            if not (root / file).is_file():
                problems.append(f"{rid}: evidence file {file} does not exist")
            elif func and not _function_defined(root / file, func):
                problems.append(f"{rid}: {func} is not defined in {file}")
    n = {label: sum(1 for r in rows if r["label"] == label) for label in LABELS}
    if problems:
        report.fail("register", f"{len(problems)} problem(s): " + "; ".join(problems[:6]))
    else:
        report.ok("register", f"{len(rows)} claims ({n['MEASURED']} measured, {n['INFERRED']} inferred, "
                              f"{n['UNVERIFIED']} unverified), every evidence path exists")


# ---- numbers the docs state ----------------------------------------------------------------------


def _num(token: str) -> int | None:
    token = token.lower()
    return int(token) if token.isdigit() else NUMBER_WORDS.get(token)


def demo_pass_count(demo_text: str) -> int:
    return demo_text.count("[PASS]")


def check_facts(root: Path, report: Report) -> None:
    import yaml

    from pq_gateway_harness import __version__
    from pq_gateway_harness.clients.profiles import DEFAULT_PROFILES
    from pq_gateway_harness.mutations.catalog import MUTATIONS

    docs = {p: p.read_text("utf-8") for p in [root / "README.md", *sorted((root / "docs").glob("*.md"))]}
    configs = len(yaml.safe_load((root / "configs/synthetic/manifest.yaml").read_text("utf-8"))["configs"])
    readme = (root / "README.md").read_text("utf-8")
    block = demo_block(readme)
    checks = demo_pass_count(block) if block else None
    problems: list[str] = []

    def expect(path: Path, pattern: str, actual: int | None, what: str) -> None:
        if actual is None:
            return
        for m in re.finditer(pattern, docs[path], re.I):
            stated = _num(m.group(1))
            if stated is not None and stated != actual:
                problems.append(f"{path.relative_to(root)}: says {m.group(0)!r} but {what} is {actual}")

    for path in docs:
        expect(path, r"\b(\d+|[a-z]+) synthetic (?:CC0 )?configs\b", configs, "the synthetic config count")
        expect(path, r"\bmake demo[^\n.]*\((\d+) checks\)", checks, "the number of demo checks")
        expect(path, r"\bchecks (\d+) expectations\b", checks, "the number of demo checks")
        expect(path, r"\b(?:all|the) (\w+) (?:built-in )?mutations\b", len(MUTATIONS), "the mutation count")
    m = re.search(r"RESULT: all (\d+) checks passed", block or "")
    if m and checks is not None and int(m.group(1)) != checks:
        problems.append(f"README demo block: RESULT says {m.group(1)} checks but lists {checks} [PASS]")
    status = re.search(r"Status: \*\*v(\d+\.\d+)", readme)
    if status and not __version__.startswith(status.group(1)):
        problems.append(f"README: status says v{status.group(1)} but the package is {__version__}")
    default_n = len(DEFAULT_PROFILES)
    for path, text in docs.items():
        for m2 in re.finditer(r"\b(\w+) (?:default|general-purpose) profiles\b", text, re.I):
            stated = _num(m2.group(1))
            if stated is not None and stated != default_n:
                problems.append(f"{path.relative_to(root)}: says {m2.group(0)!r} but there are {default_n}")
    if problems:
        report.fail("facts", f"{len(problems)} stale number(s): " + "; ".join(problems))
    else:
        report.ok("facts", f"demo checks={checks}, synthetic configs={configs}, mutations={len(MUTATIONS)}, "
                           f"default profiles={default_n}, version={__version__}")


# ---- the README demo block ----------------------------------------------------------------------


def demo_block(readme: str) -> str | None:
    m = re.search(r"```text\n(PQ Gateway Harness demo\n.*?)\n```", readme, re.S)
    return m.group(1) if m else None


def normalise_demo(text: str, root: Path) -> str:
    text = text.replace(str(root) + "/", "")
    text = re.sub(r"\d{8}T\d{6}Z", "RUN", text)
    return text.strip()


def check_demo(root: Path, demo_output: Path | None, report: Report) -> None:
    block = demo_block((root / "README.md").read_text("utf-8"))
    if block is None:
        report.fail("demo", "README.md has no demo block")
        return
    if demo_output is None:
        report.skip("demo", "no --demo-output given; the README demo block was NOT compared with a fresh run")
        return
    fresh = demo_output.read_text("utf-8")
    start = fresh.find("PQ Gateway Harness demo")
    if start == -1:
        report.fail("demo", f"{demo_output} does not contain a demo run")
        return
    a, b = normalise_demo(block, root), normalise_demo(fresh[start:], root)
    if a == b:
        report.ok("demo", f"README block equals a fresh run ({demo_pass_count(b)} checks)")
        return
    import difflib

    diff = list(difflib.unified_diff(a.splitlines(), b.splitlines(), "README", "fresh", lineterm="", n=0))
    report.fail("demo", "README demo block differs from a fresh run: " + " | ".join(diff[2:8]))


# ---- banned words ---------------------------------------------------------------------------------


def _paragraph_sentences(text: str) -> list[tuple[int, str]]:
    """(first line number, sentence) for prose; table rows are their own sentences."""
    out: list[tuple[int, str]] = []
    para: list[tuple[int, str]] = []

    def flush() -> None:
        if not para:
            return
        joined = " ".join(t for _, t in para)
        for s in re.split(r"(?<=[.!?])\s+", joined):
            out.append((para[0][0], s))
        para.clear()

    for number, line in enumerate(text.splitlines(), start=1):
        if not line.strip():
            flush()
        elif line.lstrip().startswith("|"):
            flush()
            out.append((number, line))
        else:
            para.append((number, line.strip()))
    flush()
    return out


def banned_hits(text: str) -> list[tuple[int, str, str]]:
    """Banned words outside a disclaimer. Table rows under a header that says "does not" are disclaimers."""
    hits: list[tuple[int, str, str]] = []
    header_negates = False
    in_table = False
    for number, sentence in _paragraph_sentences(text):
        if sentence.lstrip().startswith("|"):
            cells = sentence.strip().strip("|")
            if not in_table:
                header_negates = bool(NEGATION.search(cells)) and bool(re.search(r"not|n't", cells, re.I))
                in_table = True
            if set(cells) <= set("-| :"):
                continue
            if header_negates:
                continue
        else:
            in_table = False
        for m in BANNED.finditer(sentence):
            if not NEGATION.search(sentence):
                hits.append((number, m.group(0), sentence.strip()[:120]))
    return hits


def check_banned(root: Path, bundle: Path | None, demo_output: Path | None, report: Report) -> None:
    from pq_gateway_harness.reporting.policies import compute_policy_report, render_markdown_policies
    from pq_gateway_harness.reporting.summary import render_markdown, render_terminal

    sources: dict[str, str] = {"README.md": (root / "README.md").read_text("utf-8")}
    manifests = {"tests/fixtures/manifest_example.json": root / "tests/fixtures/manifest_example.json"}
    if bundle is not None:
        manifests[f"{bundle}/manifest.json"] = bundle / "manifest.json"
        if (bundle / "summary.md").is_file():
            sources[f"{bundle}/summary.md"] = (bundle / "summary.md").read_text("utf-8")
    for label, path in manifests.items():
        manifest: dict[str, Any] = json.loads(path.read_text("utf-8"))
        sources[f"report (terminal) from {label}"] = render_terminal(manifest)
        sources[f"report (markdown) from {label}"] = render_markdown(manifest)
        sources[f"policy report from {label}"] = "\n".join(render_markdown_policies(compute_policy_report(manifest)))
    if demo_output is not None:
        sources[f"demo output {demo_output.name}"] = demo_output.read_text("utf-8")
    problems = []
    for name, text in sources.items():
        for number, word, sentence in banned_hits(text):
            problems.append(f"{name}:{number}: '{word}' outside a disclaimer: {sentence}")
    if problems:
        report.fail("banned", f"{len(problems)} hit(s): " + " || ".join(problems[:5]))
    else:
        report.ok("banned", f"no banned word outside a disclaimer in {len(sources)} text(s)")


# ---- network imports --------------------------------------------------------------------------------


def network_imports(root: Path) -> list[str]:
    found = []
    for path in sorted((root / "src").rglob("*.py")):
        tree = ast.parse(path.read_text("utf-8"))
        for node in ast.walk(tree):
            names: list[str] = []
            if isinstance(node, ast.Import):
                names = [a.name for a in node.names]
            elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
                names = [node.module]
            for name in names:
                if name.split(".")[0] in NETWORK_MODULES:
                    found.append(f"{path.relative_to(root)}:{node.lineno} imports {name}")
    return found


def check_network(root: Path, report: Report) -> None:
    found = network_imports(root)
    if found:
        report.fail("network", "; ".join(found))
    else:
        n = len(list((root / "src").rglob("*.py")))
        report.ok("network", f"no import of {', '.join(sorted(NETWORK_MODULES))} in {n} source files")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--demo-output", type=Path, help="output of a fresh `make demo`")
    ap.add_argument("--bundle", type=Path, help="a results/<run-id> directory to include in the banned-word check")
    ap.add_argument("--root", type=Path, default=ROOT)
    args = ap.parse_args(argv)
    report = Report()
    check_register(args.root, report)
    check_facts(args.root, report)
    check_demo(args.root, args.demo_output, report)
    check_banned(args.root, args.bundle, args.demo_output, report)
    check_network(args.root, report)
    print(report.render())
    return 1 if report.failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
