from __future__ import annotations

import datetime as dt
import importlib.util
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("check_claims", ROOT / "tools" / "check_claims.py")
assert spec and spec.loader
cc = importlib.util.module_from_spec(spec)
sys.modules["check_claims"] = cc
spec.loader.exec_module(cc)

HEAD = "| ID | Claim | Source | Label | Evidence | Last verified |\n|---|---|---|---|---|---|\n"


def _repo(tmp_path: Path, rows: str) -> Path:
    (tmp_path / "docs").mkdir()
    (tmp_path / "docs" / "claims.md").write_text(HEAD + rows)
    (tmp_path / "real.txt").write_text("x")
    (tmp_path / "t.py").write_text("def test_a():\n    pass\n")
    return tmp_path


def _run(root: Path):
    r = cc.Report()
    cc.check_register(root, r, today=dt.date(2026, 12, 10))
    return r.lines[0]


def test_the_real_register_passes() -> None:
    r = cc.Report()
    cc.check_register(ROOT, r)
    assert r.lines[0][0] == "PASS", r.lines


def test_measured_claim_with_a_missing_file_fails(tmp_path: Path) -> None:
    status, _, detail = _run(_repo(tmp_path, "| C1 | c | s | MEASURED | `nope.txt` | 2026-12-01 |\n"))
    assert status == "FAIL" and "nope.txt" in detail


def test_measured_claim_with_a_missing_test_function_fails(tmp_path: Path) -> None:
    status, _, detail = _run(_repo(tmp_path, "| C1 | c | s | MEASURED | `t.py::test_b` | 2026-12-01 |\n"))
    assert status == "FAIL" and "test_b" in detail


def test_measured_claim_with_no_evidence_fails(tmp_path: Path) -> None:
    status, _, detail = _run(_repo(tmp_path, "| C1 | c | s | MEASURED | looked fine | 2026-12-01 |\n"))
    assert status == "FAIL" and "no evidence" in detail


def test_existing_file_and_test_pass(tmp_path: Path) -> None:
    rows = "| C1 | c | s | MEASURED | `real.txt` | 2026-12-01 |\n| C2 | c | s | MEASURED | `t.py::test_a` | 2026-12-01 |\n"
    assert _run(_repo(tmp_path, rows))[0] == "PASS"


def test_bad_label_future_date_and_duplicate_id_fail(tmp_path: Path) -> None:
    rows = (
        "| C1 | c | s | PROVEN | `real.txt` | 2026-12-01 |\n"
        "| C2 | c | s | INFERRED | because | 2027-01-01 |\n"
        "| C2 | c | s | INFERRED | because | 2026-12-01 |\n"
    )
    status, _, detail = _run(_repo(tmp_path, rows))
    assert status == "FAIL"
    assert "PROVEN" in detail and "future" in detail and "duplicate" in detail


def test_unverified_claim_needs_a_reason(tmp_path: Path) -> None:
    assert _run(_repo(tmp_path, "| C1 | c | s | UNVERIFIED |  | 2026-12-01 |\n"))[0] == "FAIL"


def test_banned_word_outside_a_disclaimer_is_a_hit() -> None:
    assert cc.banned_hits("Your config is secure.")
    assert cc.banned_hits("This is a quantum-proof setup.")
    assert cc.banned_hits("Overall score: 9/10")


def test_banned_word_in_a_disclaimer_is_allowed() -> None:
    assert not cc.banned_hits("This is not a security score.")
    assert not cc.banned_hits("The harness never calls a config compliant.")
    assert not cc.banned_hits("It does **not** certify anything as secure.")


def test_a_disclaimer_in_one_sentence_does_not_excuse_the_next() -> None:
    assert cc.banned_hits("This is not a score. Your config is secure.")


def test_table_rows_under_a_negating_header_are_disclaimers() -> None:
    table = "| Verdict | Does not mean |\n|---|---|\n| X | That the config is secure. |\n"
    assert not cc.banned_hits(table)
    assert cc.banned_hits("| Verdict | Meaning |\n|---|---|\n| X | The config is secure. |\n")


def test_demo_block_comparison_ignores_the_run_id_and_catches_a_change(tmp_path: Path) -> None:
    block = (
        "PQ Gateway Harness demo\n  [PASS] a\nRESULT: all 1 checks passed\nbundle: results/20261210T054250Z"
    )
    (tmp_path / "README.md").write_text(f"```text\n{block}\n```\n")
    fresh = tmp_path / "fresh.txt"
    fresh.write_text("noise\n" + block.replace("20261210T054250Z", "20270101T000000Z") + "\n")
    r = cc.Report()
    cc.check_demo(tmp_path, fresh, r)
    assert r.lines[0][0] == "PASS", r.lines
    fresh.write_text(block.replace("[PASS] a", "[PASS] b"))
    r = cc.Report()
    cc.check_demo(tmp_path, fresh, r)
    assert r.lines[0][0] == "FAIL"


def test_demo_check_is_skipped_not_passed_without_output(tmp_path: Path) -> None:
    (tmp_path / "README.md").write_text("```text\nPQ Gateway Harness demo\n  [PASS] a\n```\n")
    r = cc.Report()
    cc.check_demo(tmp_path, None, r)
    assert r.lines[0][0] == "SKIP"


def test_a_network_import_is_found(tmp_path: Path) -> None:
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "a.py").write_text("import json\nimport urllib.request\n")
    assert cc.network_imports(tmp_path) == ["src/a.py:2 imports urllib.request"]
