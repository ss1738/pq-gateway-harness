"""Mutations must reach the setting that is in force; checked against a real nginx."""

import json
from pathlib import Path
from typing import Any

from pq_gateway_harness.config.project import DEFAULT_CLIENT_IMAGE
from pq_gateway_harness.orchestrate import RunOptions, execute_run
from tests.integration.conftest import ROOT, result

BASE = (ROOT / "configs/synthetic/nginx/nginx-hybrid-explicit.conf").read_text()
INLINE = "        listen 8443 ssl;"


def run(tmp: Path, name: str, text: str, mutations: list[str]) -> dict[str, Any]:
    cfg = tmp / name
    cfg.mkdir()
    (cfg / f"{name}.conf").write_text(text)
    run_dir = execute_run(
        RunOptions(inputs=[cfg], images=["nginx:1.29"], output_dir=tmp / f"out-{name}",
                   client_image=DEFAULT_CLIENT_IMAGE, mutations=mutations)
    )  # fmt: skip
    doc: dict[str, Any] = json.loads((run_dir / "manifest.json").read_text())
    doc["_cov"] = json.loads((run_dir / "coverage.json").read_text())
    return doc


def states(doc: dict[str, Any]) -> dict[str, tuple[str, str | None]]:
    return {c["mutation"]: (c["state"], c["not_applicable_reason"]) for c in doc["_cov"]["cells"]}


def test_invalid_group_is_detected_on_a_config_with_a_server_level_list_and_no_pq_group(
    tmp_path: Path,
) -> None:
    classical = BASE.replace("X25519MLKEM768:X25519:prime256v1:secp384r1", "X25519:prime256v1:secp384r1")
    doc = run(tmp_path, "classical", classical, ["invalid-group"])
    assert states(doc)["invalid-group"] == ("DETECTED", None)  # was NOT_DETECTED: the insert was shadowed


def test_ssl_conf_command_groups_shadows_the_group_mutations(tmp_path: Path) -> None:
    text = BASE.replace(INLINE, INLINE + "\n        ssl_conf_command Groups X25519MLKEM768:X25519;")
    doc = run(tmp_path, "shadow", text, ["hybrid-removal", "classical-first", "invalid-group"])
    s = states(doc)
    assert s["hybrid-removal"] == ("NOT_APPLICABLE", "SHADOWED")
    assert s["classical-first"] == ("NOT_APPLICABLE", "SHADOWED")
    assert s["invalid-group"] == ("DETECTED", None)  # nginx still rejects the invalid name
    hr = next(m for m in doc["_cov"]["mutations"] if m["id"] == "hybrid-removal")
    assert hr["applicable"] == 0 and hr["detection_rate"] is None  # a shadowed cell is not a miss
    cell = next(c for c in doc["_cov"]["cells"] if c["mutation"] == "hybrid-removal")
    assert "ssl_conf_command Groups" in cell["detail"]
    r = result(doc, doc["results"][0]["config_id"])
    assert r["mutations"][0]["verdict"] == "MUTATION_INVALID" and r["mutations"][0]["shadowed"]


def test_classical_first_depends_on_nginx_server_preference(tmp_path: Path) -> None:
    """Measured: nginx follows the client's group order unless ssl_prefer_server_ciphers is on."""
    client_order = run(tmp_path, "client", BASE, ["classical-first"])
    assert states(client_order)["classical-first"] == ("NOT_DETECTED", None)
    server_order = run(
        tmp_path,
        "server",
        BASE.replace(INLINE, INLINE + "\n        ssl_prefer_server_ciphers on;"),
        ["classical-first"],
    )
    assert states(server_order)["classical-first"] == ("DETECTED", None)
