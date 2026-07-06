"""Tests de l'interface web IVSA (`ivsa.web`).

L'analyse réelle des captures nécessitant TShark, les jobs d'analyse et les
extractions détaillées sont monkeypatchés pour retourner des structures
synthétiques : les tests valident la coordination (workspace, statuts de job,
endpoints, livrables), pas le parsing réseau déjà couvert par test_parser.py.
"""

from __future__ import annotations

import time

import pytest
from fastapi.testclient import TestClient

import ivsa.web.app as web_app
from ivsa.core.rules_engine import AncillaryFlowObservations
from tests.fixtures.snapshot_builder import endpoint, kpi_report, snapshot
from tests.test_campaign import _audio_media, _dialogs, _message

from ivsa.core.topology import DeviceRole, TopologyNode, TrunkLink, VoipTopology
from ivsa.core.models import Transport


def _synthetic_snapshot():
    nodes = [
        TopologyNode(ip="172.30.105.1", role=DeviceRole.IPBX, mac_address="00:11:22:33:44:55"),
        TopologyNode(ip="203.0.113.10", role=DeviceRole.SBC_OPERATOR),
    ]
    trunks = [
        TrunkLink(
            local_endpoint=endpoint("172.30.105.1"),
            remote_endpoint=endpoint("203.0.113.10"),
            transport=Transport.UDP,
        )
    ]
    return snapshot(nodes, trunks, kpi_report(80.0, 100.0, [503]))


def _synthetic_structures(pcap_path):
    messages = [
        _message(1, call_id="c1", cseq_number=1, cseq_method="INVITE",
                 sdp_media=[_audio_media("G729", "PCMA", "telephone-event")]),
        _message(2, call_id="c1", is_request=False, method=None, status_code=200,
                 reason_phrase="OK", cseq_number=1, cseq_method="INVITE"),
    ]
    return {
        "messages": messages,
        "dialogs": _dialogs(messages),
        "flows": [],
        "keepalives": [],
        "rtp_teardown_samples": [],
        "ancillary_observations": AncillaryFlowObservations(),
        "total_frames": 12,
    }


@pytest.fixture()
def client(tmp_path, monkeypatch):
    monkeypatch.setattr(web_app, "_analyze_snapshot", lambda pcap_path: _synthetic_snapshot())
    monkeypatch.setattr(web_app, "_extract_structures", _synthetic_structures)
    app = web_app.create_app(tmp_path / "workspace")
    with TestClient(app) as test_client:
        yield test_client


def _upload(client: TestClient, filename: str = "capture.pcapng") -> str:
    response = client.post("/api/captures", files={"pcap": (filename, b"\xd4\xc3\xb2\xa1fake")})
    assert response.status_code == 202
    capture_id = response.json()["id"]
    for _ in range(50):
        meta = next(m for m in client.get("/api/captures").json() if m["id"] == capture_id)
        if meta["status"] != "processing":
            assert meta["status"] == "done", meta.get("error")
            return capture_id
        time.sleep(0.1)
    raise AssertionError("L'analyse en arrière-plan n'a pas abouti dans le délai imparti.")


def test_health_reports_capabilities(client):
    payload = client.get("/api/health").json()
    assert {"tshark_available", "ollama_available", "workspace", "captures"} <= set(payload)


def test_index_and_static_assets_served(client):
    assert client.get("/").status_code == 200
    assert "IVSA" in client.get("/").text
    assert client.get("/static/app.js").status_code == 200
    assert client.get("/static/style.css").status_code == 200


def test_plan_endpoint_returns_generic_plan(client):
    plan = client.get("/api/plan").json()
    assert plan["metadata"]["plan_name"]
    assert any(category["id"] == "BC" for category in plan["categories"])


def test_upload_rejects_non_pcap(client):
    response = client.post("/api/captures", files={"pcap": ("notes.txt", b"abc")})
    assert response.status_code == 400


def test_upload_and_background_analysis(client):
    capture_id = _upload(client)
    detail = client.get(f"/api/captures/{capture_id}").json()
    assert detail["meta"]["status"] == "done"
    assert detail["meta"]["summary"]["sip_messages"] == 4
    assert detail["snapshot"]["topology"]["nodes"]


def test_campaign_run_persist_and_reports(client):
    capture_id = _upload(client)
    response = client.post(
        f"/api/captures/{capture_id}/campaign",
        json={
            "environment": {"organization": "Org", "operator": "Opérateur X", "ipbx_vendor": "IPBX Y"},
            "profile_overrides": {"codec_order": ["G729", "PCMA"]},
        },
    )
    assert response.status_code == 200
    payload = response.json()
    assert payload["verdict"] in ("VALIDE", "VALIDE AVEC RESERVES", "NON VALIDE", "NON EVALUABLE")
    assert payload["stats"]["ok"] >= 1
    assert all("status" in category for category in payload["categories"])

    # La campagne est persistée et re-consultable.
    stored = client.get(f"/api/captures/{capture_id}/campaign")
    assert stored.status_code == 200
    assert stored.json()["verdict"] == payload["verdict"]

    markdown = client.get(f"/api/captures/{capture_id}/campaign/report.md")
    assert markdown.status_code == 200
    assert "Rapport des tests et validation d'interopérabilité" in markdown.text
    assert "Opérateur X" in markdown.text

    docx = client.get(f"/api/captures/{capture_id}/campaign/report.docx")
    assert docx.status_code == 200
    assert docx.headers["content-type"].startswith("application/vnd.openxmlformats")
    assert len(docx.content) > 0


def test_campaign_invalid_override_returns_400(client):
    capture_id = _upload(client)
    response = client.post(
        f"/api/captures/{capture_id}/campaign",
        json={"profile_overrides": {"parametre_inconnu": 1}},
    )
    assert response.status_code == 400


def test_guide_generation(client):
    capture_id = _upload(client)
    response = client.post(
        f"/api/captures/{capture_id}/guide",
        json={"environment": {"operator": "Opérateur X", "ipbx_vendor": "IPBX Y"}},
    )
    assert response.status_code == 200
    markdown = response.json()["markdown"]
    assert "Guide de configuration" in markdown
    assert "Opérateur X" in markdown


def test_audit_endpoint_runs_ruleset(client):
    capture_id = _upload(client)
    response = client.post(
        f"/api/captures/{capture_id}/audit",
        json={"sbc_sip_ips": ["203.0.113.10"], "sbc_rtp_ips": []},
    )
    assert response.status_code == 200
    payload = response.json()
    assert payload["checks"]
    assert "pass_count" in payload and "fail_count" in payload
    assert payload["kpi"]["invite"]["success_rate_percent"] == 100.0


def test_audit_persist_and_deliverables(client):
    capture_id = _upload(client)

    # Livrables indisponibles tant qu'aucun audit n'a été exécuté.
    assert client.get(f"/api/captures/{capture_id}/audit").status_code == 404
    assert client.get(f"/api/captures/{capture_id}/audit/report.docx").status_code == 404

    response = client.post(
        f"/api/captures/{capture_id}/audit",
        json={
            "sbc_sip_ips": ["203.0.113.10"],
            "client_name": "Client Démo",
            "site_name": "Siège",
            "operator": "Opérateur X",
        },
    )
    assert response.status_code == 200
    assert response.json()["metadata"]["client_name"] == "Client Démo"
    assert response.json()["metadata"]["sbc_sip_endpoint"] == "203.0.113.10"

    # L'audit est persisté et re-consultable.
    stored = client.get(f"/api/captures/{capture_id}/audit")
    assert stored.status_code == 200
    assert stored.json()["metadata"]["client_name"] == "Client Démo"

    docx = client.get(f"/api/captures/{capture_id}/audit/report.docx")
    assert docx.status_code == 200
    assert docx.headers["content-type"].startswith("application/vnd.openxmlformats")
    assert len(docx.content) > 0

    ndjson = client.get(f"/api/captures/{capture_id}/audit/anomalies.ndjson")
    assert ndjson.status_code == 200
    assert ndjson.headers["content-type"].startswith("application/x-ndjson")


def test_diff_between_two_captures(client):
    baseline_id = _upload(client, "j1.pcapng")
    current_id = _upload(client, "j2.pcapng")
    response = client.post("/api/diff", json={"baseline_id": baseline_id, "current_id": current_id})
    assert response.status_code == 200
    assert response.json()["has_drift"] is False


def test_diff_unknown_capture_is_404(client):
    assert client.post("/api/diff", json={"baseline_id": "x", "current_id": "y"}).status_code == 404


def test_ai_report_uses_snapshot(client, monkeypatch):
    import ivsa.sip_analyzer_ai as ai_module

    monkeypatch.setattr(
        ai_module, "build_audit_report", lambda snapshot, **kwargs: "# Rapport IA\n\nSynthèse."
    )
    capture_id = _upload(client)
    response = client.post(f"/api/captures/{capture_id}/ai-report", json={})
    assert response.status_code == 200
    assert response.json()["markdown"].startswith("# Rapport IA")


def test_delete_capture(client):
    capture_id = _upload(client)
    assert client.delete(f"/api/captures/{capture_id}").status_code == 200
    assert client.get(f"/api/captures/{capture_id}").status_code == 404
