from __future__ import annotations

import re
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
GENERATOR = re.compile(
    r"slsa-framework/slsa-github-generator/\.github/workflows/generator_generic_slsa3\.yml@v\d+\.\d+\.\d+"
)
WORKFLOWS = sorted((ROOT / ".github" / "workflows").glob("*.yml"))


def _uses(path: Path) -> list[str]:
    return re.findall(r"^\s*-?\s*uses:\s*(\S.*)$", path.read_text("utf-8"), re.M)


def test_every_action_is_pinned_by_full_commit_sha_with_a_version_comment() -> None:
    assert WORKFLOWS
    for wf in WORKFLOWS:
        for line in _uses(wf):
            ref = line.split("#")[0].strip()
            if ref.startswith("./"):
                continue
            if GENERATOR.fullmatch(ref):
                # The generator fails when referenced by hash; docs/releasing.md explains this exception.
                continue
            # a reusable workflow or action must be name@<40 hex>, and say which version that is
            assert re.fullmatch(r"[\w./-]+@[0-9a-f]{40}", ref), f"{wf.name}: {line} is not pinned by SHA"
            assert re.search(r"#\s*v\d", line), f"{wf.name}: {line} has no version comment"


def test_top_level_permissions_are_read_only() -> None:
    for wf in WORKFLOWS:
        perms = yaml.safe_load(wf.read_text("utf-8")).get("permissions")
        assert perms is not None, f"{wf.name} sets no top-level permissions"
        assert perms in ({}, {"contents": "read"}), f"{wf.name}: top-level permissions are {perms}"


def test_ci_installs_from_the_hashed_lockfile() -> None:
    ci = (ROOT / ".github" / "workflows" / "ci.yml").read_text("utf-8")
    assert "pip install --require-hashes -r requirements-dev.txt" in ci
    assert 'pip install -e ".[dev]"' not in ci
    lock = (ROOT / "requirements-dev.txt").read_text("utf-8")
    pins = re.findall(r"^[A-Za-z0-9_.-]+==\S+", lock, re.M)
    assert pins and lock.count("--hash=sha256:") >= len(pins)


def test_dependabot_watches_actions_pip_and_docker_weekly() -> None:
    cfg = yaml.safe_load((ROOT / ".github" / "dependabot.yml").read_text("utf-8"))
    got = {u["package-ecosystem"]: u["schedule"]["interval"] for u in cfg["updates"]}
    assert got == {"github-actions": "weekly", "pip": "weekly", "docker": "weekly"}


def test_the_release_workflow_signs_and_attests_and_only_drafts() -> None:
    wf = (ROOT / ".github" / "workflows" / "release.yml").read_text("utf-8")
    cfg = yaml.safe_load(wf)
    assert cfg["permissions"] == {"contents": "read"}
    assert "cosign sign-blob --yes --bundle" in wf
    assert "generator_generic_slsa3.yml@v" in wf
    assert "--draft" in wf  # nothing is published by the workflow itself
    jobs = cfg["jobs"]
    # id-token and contents:write are granted only to the jobs that need them
    assert jobs["sign"]["permissions"]["id-token"] == "write"
    assert jobs["release"]["permissions"] == {"contents": "write"}
    assert "permissions" not in jobs["build"]


def test_the_provenance_job_grants_what_the_slsa_generator_asks_for() -> None:
    """GitHub refuses to start a run when a called workflow asks for more than its caller grants. The generator's
    nested `upload-assets` job asks for `contents: write`, so a caller with `contents: read` fails at startup with
    zero jobs (found in the release rehearsal, run 48623719243). The generator README's own example grants all three."""
    cfg = yaml.safe_load((ROOT / ".github" / "workflows" / "release.yml").read_text("utf-8"))
    assert cfg["jobs"]["provenance"]["permissions"] == {
        "actions": "read",
        "id-token": "write",
        "contents": "write",
    }
