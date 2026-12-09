import subprocess
from pathlib import Path

from pq_gateway_harness.mutations.catalog import get_mutations
from pq_gateway_harness.provenance import build_flags, git_state, mutation_registry


def _git(repo: Path, *args: str) -> None:
    subprocess.run(
        ["git", "-c", "user.name=t", "-c", "user.email=t@example.invalid", *args], cwd=repo, check=True,
        capture_output=True,
    )  # fmt: skip


def test_git_state_clean_dirty_and_untracked(tmp_path: Path) -> None:
    _git(tmp_path, "init", "-q")
    (tmp_path / "a.txt").write_text("one\n")
    _git(tmp_path, "add", "a.txt")
    _git(tmp_path, "commit", "-q", "-m", "x")
    clean = git_state(tmp_path)
    assert clean["available"] and clean["dirty"] is False and clean["diff_sha256"] is None
    assert len(clean["commit"]) == 40
    (tmp_path / "a.txt").write_text("two\n")
    dirty = git_state(tmp_path)
    assert dirty["dirty"] is True and len(dirty["diff_sha256"]) == 64
    (tmp_path / "a.txt").write_text("three\n")
    assert git_state(tmp_path)["diff_sha256"] != dirty["diff_sha256"]
    (tmp_path / "new.txt").write_text("n\n")
    assert git_state(tmp_path)["untracked"] == ["new.txt"]


def test_git_state_outside_a_repository_is_null_not_guessed(tmp_path: Path) -> None:
    state = git_state(tmp_path)
    assert state["available"] is False and state["commit"] is None and state["dirty"] is None


def test_build_flags_from_gateway_output() -> None:
    assert build_flags("nginx", "configure arguments: --with-http_ssl_module --with-threads\n")["text"] == (
        "--with-http_ssl_module --with-threads"
    )
    hp = "Build options :\n  TARGET  = linux-glibc\n  CC = cc\n\nFeature list : +EPOLL\n"
    assert build_flags("haproxy", hp)["text"] == "TARGET = linux-glibc CC = cc"
    assert build_flags("nginx", "nothing")["text"] is None


def test_mutation_registry_hash_is_stable_and_lists_ids() -> None:
    a = mutation_registry(get_mutations(["hybrid-removal", "classical-first"]))
    assert a == mutation_registry(get_mutations(["classical-first", "hybrid-removal"]))
    assert a["ids"] == ["classical-first", "hybrid-removal"] and len(a["catalog_sha256"]) == 64


def test_every_null_in_the_record_has_a_reason() -> None:
    from pq_gateway_harness.provenance import null_reasons

    doc = {"harness": {"git": {"commit": None, "dirty": None}}, "images": [{"digest": None}], "ok": 1}
    reasons = null_reasons(doc)
    assert set(reasons) == {"harness.git.commit", "harness.git.dirty", "images[0].digest"}
    assert "git checkout" in reasons["harness.git.commit"] and reasons["images[0].digest"]


def test_environment_record_is_schema_valid_and_written_to_the_bundle(tmp_path: Path) -> None:
    import json

    import jsonschema

    from pq_gateway_harness.docker.images import ImageInfo
    from pq_gateway_harness.provenance import build_environment, git_state

    class FakeDocker:
        def run(self, args: list[str], **_: object) -> subprocess.CompletedProcess[str]:
            return subprocess.CompletedProcess(args, 1, "", "")

        def versions(self) -> dict[str, None]:
            return {"client": None, "server": None}

    info = ImageInfo(ref="nginx:1.29", gateway="nginx", present=True)
    env = build_environment(
        run_id="r", started_utc="2026-12-09T00:00:00+00:00", docker=FakeDocker(),  # type: ignore[arg-type]
        image_infos={"nginx:1.29": info}, capabilities={"nginx:1.29": {"capable": None}},
        client_image={"ref": "c"}, profiles=[], mutations=get_mutations(["hybrid-removal"]),
    )  # fmt: skip
    (tmp_path / "environment.json").write_text(json.dumps(env))
    schema = json.loads(
        (Path(__file__).parents[2] / "src/pq_gateway_harness/results/manifest.schema.json").read_text()
    )
    jsonschema.validate({"environment": json.loads((tmp_path / "environment.json").read_text())},
                        {"type": "object", "properties": {"environment": schema["properties"]["environment"]}})  # fmt: skip
    assert env["docker"]["server_version"] is None and "docker.server_version" in env["null_reasons"]
    assert env["images"][0]["digest"] is None and "images[0].digest" in env["null_reasons"]
    assert git_state()["available"] in (True, False)
