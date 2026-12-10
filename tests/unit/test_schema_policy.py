from __future__ import annotations

import json
import re
from pathlib import Path

from pq_gateway_harness.provenance import RESULT_SCHEMA_VERSION

ROOT = Path(__file__).resolve().parents[2]


def _accepted() -> list[str]:
    schema = json.loads((ROOT / "src/pq_gateway_harness/results/manifest.schema.json").read_text("utf-8"))
    return list(schema["properties"]["schema_version"]["enum"])


def test_the_version_the_harness_writes_is_accepted_and_is_the_newest() -> None:
    accepted = _accepted()
    assert RESULT_SCHEMA_VERSION in accepted
    key = [tuple(int(x) for x in v.split(".")) for v in accepted]
    assert max(key) == tuple(int(x) for x in RESULT_SCHEMA_VERSION.split("."))


def test_the_documented_version_table_lists_exactly_the_accepted_versions() -> None:
    text = (ROOT / "docs/result-schema.md").read_text("utf-8")
    documented = re.findall(r"^\| `(\d+\.\d+)` \|", text, re.M)
    assert documented == _accepted()


def test_minor_versions_are_consecutive_within_the_major() -> None:
    minors = [int(v.split(".")[1]) for v in _accepted() if v.startswith("1.")]
    assert minors == list(range(len(minors)))


def test_the_schema_policy_names_the_current_manifest_version() -> None:
    policy = (ROOT / "docs/schema-policy.md").read_text("utf-8")
    assert f"| `{RESULT_SCHEMA_VERSION}` |" in policy
    for v in _accepted():
        assert f"`{v}`" in policy
