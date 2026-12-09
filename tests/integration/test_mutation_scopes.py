"""Mutations must reach the setting that is in force; checked against a real nginx."""

import json
from pathlib import Path
from typing import Any

from pq_gateway_harness.config.project import DEFAULT_CLIENT_IMAGE
from pq_gateway_harness.orchestrate import RunOptions, execute_run
from tests.integration.conftest import ROOT, result

BASE = (ROOT / "configs/synthetic/nginx/nginx-hybrid-explicit.conf").read_text()
INLINE = "        listen 8443 ssl;"


def run(
    tmp: Path, name: str, text: str, mutations: list[str], profiles: list[str] | None = None
) -> dict[str, Any]:
    cfg = tmp / name
    cfg.mkdir()
    (cfg / f"{name}.conf").write_text(text)
    run_dir = execute_run(
        RunOptions(inputs=[cfg], images=["nginx:1.29"], output_dir=tmp / f"out-{name}",
                   client_image=DEFAULT_CLIENT_IMAGE, mutations=mutations,
                   **({"profiles": profiles} if profiles else {}))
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


TLS12_ONLY = (ROOT / "configs/synthetic/nginx/nginx-tls12-only-no-pq.conf").read_text()


def test_tls12_only_config_is_unobservable_to_tls13_clients_but_the_mutation_does_work(
    tmp_path: Path,
) -> None:
    """Measured: with only TLS 1.3 clients no baseline handshake completes, so nothing can change."""
    tls13_clients = ["pq-only", "browser-like", "classical-only"]  # what `init` writes to the project file
    blind = run(tmp_path, "blind", TLS12_ONLY, ["classical-first", "no-classical-fallback"], tls13_clients)
    s = states(blind)
    assert s["classical-first"] == ("NOT_APPLICABLE", "NO_PQ_TO_LOSE")  # baseline negotiated no hybrid
    assert s["no-classical-fallback"] == ("NOT_APPLICABLE", "NO_OBSERVABLE_BASELINE")  # not NO_PQ_TO_LOSE
    seen = run(tmp_path, "seen", TLS12_ONLY, ["no-classical-fallback"],
               profiles=[*tls13_clients, "tls12-only"])  # fmt: skip
    assert states(seen)["no-classical-fallback"] == ("DETECTED", None)  # it does take effect


def test_classical_first_that_negotiated_hybrid_is_still_a_miss_on_nginx(tmp_path: Path) -> None:
    doc = run(tmp_path, "hybrid", BASE, ["classical-first"])
    assert any(p["hybrid_used"] for p in doc["results"][0]["baseline"]["profiles"])
    assert states(doc)["classical-first"] == ("NOT_DETECTED", None)


def test_classical_first_on_haproxy_follows_server_order_unless_prefer_client_ciphers(tmp_path: Path) -> None:
    """Measured on haproxy:3.2: the mirror image of the nginx behaviour."""
    base = (ROOT / "configs/synthetic/haproxy/haproxy-hybrid-explicit.cfg").read_text()

    def hp(name: str, text: str) -> dict[str, Any]:
        cfg = tmp_path / name
        cfg.mkdir()
        (cfg / f"{name}.cfg").write_text(text)
        run_dir = execute_run(
            RunOptions(inputs=[cfg], images=["haproxy:3.2"], output_dir=tmp_path / f"out-{name}",
                       client_image=DEFAULT_CLIENT_IMAGE, mutations=["classical-first"])
        )  # fmt: skip
        return {"_cov": json.loads((run_dir / "coverage.json").read_text())}

    assert states(hp("server", base))["classical-first"] == ("DETECTED", None)
    client = base.replace("global\n", "global\n    ssl-default-bind-options prefer-client-ciphers\n", 1)
    assert states(hp("client", client))["classical-first"] == ("NOT_DETECTED", None)
