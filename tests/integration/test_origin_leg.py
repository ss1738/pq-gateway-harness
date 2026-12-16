import json
from pathlib import Path
from typing import Any

from pq_gateway_harness.config.project import DEFAULT_CLIENT_IMAGE
from pq_gateway_harness.orchestrate import RunOptions, execute_run
from pq_gateway_harness.results.schema import validate_manifest
from tests.integration.conftest import IMAGES, ROOT, result


def _run(out: Path) -> dict[str, Any]:
    run_dir = execute_run(
        RunOptions(
            inputs=[ROOT / "configs" / "origin"],
            images=IMAGES,
            output_dir=out,
            client_image=DEFAULT_CLIENT_IMAGE,
            profiles=["browser-like", "classical-only"],
            mutations=[],
        )
    )
    doc: dict[str, Any] = json.loads((run_dir / "manifest.json").read_text())
    doc["_dir"] = str(run_dir)
    return doc


def test_hybrid_edge_with_classical_origin_records_the_split(tmp_path: Path) -> None:
    doc = _run(tmp_path)
    validate_manifest({k: v for k, v in doc.items() if k != "_dir"})
    for cid, image in (
        ("nginx-hybrid-edge-classical-origin", "nginx:1.29"),
        ("haproxy-hybrid-edge-classical-origin", "haproxy:3.2"),
        ("haproxy-hybrid-edge-haproxy-classical-origin", "haproxy:3.2"),
    ):
        r = result(doc, cid, image)
        assert r["baseline"]["start"]["started"], (cid, r["baseline"]["start"])
        assert "PQ_HYBRID_NEGOTIATED" in r["baseline"]["verdicts"], cid
        leg = r["baseline"]["origin_leg"]
        assert leg["origin_started"] is True, cid
        assert leg["http_through_edge"] is True, (cid, leg)
        http_text = (Path(doc["_dir"]) / leg["http_log"]).read_text()
        assert "HTTP/1.1 200" in http_text or "HTTP/1.0 200" in http_text, (cid, http_text[-400:])
        assert leg["source"] == "origin_access_log", (cid, leg)
        assert leg["origin_group"] == "X25519", (cid, leg)
        assert "ORIGIN_LEG_NOT_HYBRID" in r["baseline"]["verdicts"], cid
        assert "CLIENT_HYBRID_ORIGIN_NOT_HYBRID" in r["baseline"]["verdicts"], cid
        assert (Path(doc["_dir"]) / leg["origin_log"]).is_file()


def test_haproxy_hybrid_origin_control_records_hybrid_on_the_origin_leg(tmp_path: Path) -> None:
    doc = _run(tmp_path)
    r = result(doc, "haproxy-hybrid-edge-haproxy-hybrid-origin", "haproxy:3.2")
    assert r["baseline"]["start"]["started"], r["baseline"]["start"]
    assert "PQ_HYBRID_NEGOTIATED" in r["baseline"]["verdicts"]
    assert r["baseline"]["origin_leg"]["origin_group"] == "X25519MLKEM768"
    assert "ORIGIN_LEG_HYBRID" in r["baseline"]["verdicts"]
    assert "CLIENT_HYBRID_ORIGIN_NOT_HYBRID" not in r["baseline"]["verdicts"]


def test_hybrid_origin_control_can_negotiate_hybrid_on_the_origin_leg(tmp_path: Path) -> None:
    doc = _run(tmp_path)
    r = result(doc, "nginx-hybrid-edge-hybrid-origin", "nginx:1.29")
    assert r["baseline"]["start"]["started"]
    assert "PQ_HYBRID_NEGOTIATED" in r["baseline"]["verdicts"]
    assert r["baseline"]["origin_leg"]["origin_group"] == "X25519MLKEM768"
    assert "ORIGIN_LEG_HYBRID" in r["baseline"]["verdicts"]
    assert "CLIENT_HYBRID_ORIGIN_NOT_HYBRID" not in r["baseline"]["verdicts"]


def test_a_non_proxying_edge_does_not_inherit_the_readiness_origin_group(tmp_path: Path) -> None:
    edge = tmp_path / "edge.conf"
    origin = tmp_path / "origin.cfg"
    edge.write_text(
        "worker_processes 1;\n"
        "pid /tmp/nginx.pid;\n"
        "error_log /dev/stderr info;\n"
        "events { worker_connections 64; }\n"
        "http {\n"
        "    server {\n"
        "        listen 8443 ssl;\n"
        "        server_name app.test;\n"
        "        ssl_certificate /etc/pqgh/site.crt;\n"
        "        ssl_certificate_key /etc/pqgh/site.key;\n"
        "        ssl_protocols TLSv1.3;\n"
        "        ssl_ecdh_curve X25519MLKEM768:X25519;\n"
        '        return 200 "edge\\n";\n'
        "    }\n"
        "}\n"
    )
    origin.write_text((ROOT / "configs" / "origin" / "haproxy-origin-hybrid.cfg").read_text())
    run_dir = execute_run(
        RunOptions(
            inputs=[edge],
            images=["nginx:1.29", "haproxy:3.2"],
            output_dir=tmp_path / "out",
            client_image=DEFAULT_CLIENT_IMAGE,
            profiles=["browser-like"],
            mutations=[],
            origin_config=origin,
            origin_image="haproxy:3.2",
        )
    )
    doc: dict[str, Any] = json.loads((run_dir / "manifest.json").read_text())
    r = doc["results"][0]
    assert r["baseline"]["start"]["started"], r["baseline"]["start"]
    assert "PQ_HYBRID_NEGOTIATED" in r["baseline"]["verdicts"]
    leg = r["baseline"]["origin_leg"]
    http_text = (run_dir / leg["http_log"]).read_text()
    assert "HTTP/1.1 200" in http_text
    assert any(line.strip() == "edge" for line in http_text.splitlines())
    assert leg["http_through_edge"] is True
    assert leg["origin_group"] is None, leg
    assert "ORIGIN_LEG_NOT_OBSERVED" in r["baseline"]["verdicts"]
    assert "ORIGIN_LEG_HYBRID" not in r["baseline"]["verdicts"]
    origin_log = (run_dir / leg["origin_log"]).read_text()
    assert "group=X25519MLKEM768" in origin_log  # readiness was logged; it must not become the verdict


def test_origin_leg_stays_offline(tmp_path: Path) -> None:
    doc = _run(tmp_path)
    starts = [c["argv"] for c in doc["commands"] if "-d" in c["argv"] and "--name" in c["argv"]]
    assert starts
    for argv in starts:
        net = argv[argv.index("--network") + 1]
        assert net == "none" or net.startswith("container:"), argv
    for c in doc["commands"]:
        if c["argv"][1:2] == ["run"] and "--network" in c["argv"]:
            net = c["argv"][c["argv"].index("--network") + 1]
            assert net == "none" or net.startswith("container:")
