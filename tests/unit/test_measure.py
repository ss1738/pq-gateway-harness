import json
import subprocess
from typing import Any

from pq_gateway_harness.knowledge import Knowledge, load_knowledge
from pq_gateway_harness.knowledge.measure import facts_document, haproxy_accepts, measure_paths


class FakeDocker:
    """Records the argv it is given and answers with a canned result."""

    def __init__(self, stdout: str = "", stderr: str = "", code: int = 0) -> None:
        self.calls: list[tuple[list[str], str | None]] = []
        self.result = (stdout, stderr, code)

    def run(self, args: list[str], timeout: float = 120, input_text: str | None = None) -> Any:
        self.calls.append((args, input_text))
        return subprocess.CompletedProcess(args, self.result[2], self.result[0], self.result[1])


def test_measure_paths_runs_one_container_as_root_with_no_network() -> None:
    docker = FakeDocker(stdout="present /a\nabsent /b\n")
    assert measure_paths(docker, "img", ["/a", "/b"]) == {"/a": True, "/b": False}  # type: ignore[arg-type]
    argv = docker.calls[0][0]
    assert argv[:7] == ["run", "--rm", "--network", "none", "--user", "root", "--entrypoint"]
    assert argv[-2:] == ["/a", "/b"] and len(docker.calls) == 1


def test_a_path_that_could_not_be_measured_is_omitted_not_recorded_absent() -> None:
    assert measure_paths(FakeDocker(stdout="present /a\n"), "img", ["/a", "/b"]) == {"/a": True}  # type: ignore[arg-type]


def test_haproxy_keyword_probe_records_the_exact_error() -> None:
    bad = FakeDocker(stdout="[ALERT] (1) : config : unknown keyword 'x' in 'global' section", code=1)
    out = haproxy_accepts(bad, "haproxy:2.8", "x 1")  # type: ignore[arg-type]
    assert out["accepted"] is False and "unknown keyword" in out["evidence"] and out["exit_code"] == 1
    cfg = bad.calls[0][1] or ""
    assert "frontend f" in cfg and "x 1" in cfg  # a listener is present, so exit 0 means 'accepted'
    assert haproxy_accepts(FakeDocker(), "haproxy:3.2", "x 1")["accepted"] is True  # type: ignore[arg-type]


def test_the_facts_document_is_what_the_knowledge_loader_reads() -> None:
    entry = {"ref": "haproxy:9", "gateway": "haproxy", "gateway_version": "9.0.1", "id": "sha256:1",
             "digest": "haproxy@sha256:2", "arch": "arm64", "paths": {"/x": True}, "keywords": {}}  # fmt: skip
    doc = facts_document([entry], "test")
    k = Knowledge(json.loads(json.dumps(doc)))
    assert k.images[0].paths == {"/x": True} and k.images[0].image_id == "sha256:1"
    assert doc["schema_version"] == 1 and doc["tool"] == "test"


def test_committed_knowledge_file_has_the_merged_format() -> None:
    k = load_knowledge()
    assert len(k.images) == 6 and all(i.digest and i.image_id for i in k.images)
    doc = json.loads(
        (
            __import__("pathlib").Path(__file__).parents[2]
            / "src/pq_gateway_harness/knowledge/official_images.json"
        ).read_text()
    )
    assert doc["tool"] == "tools/record_official_image_facts.py"
    assert all("tls_library" in i for i in doc["images"])
