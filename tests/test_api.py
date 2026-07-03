from __future__ import annotations

import requests
from fastapi.testclient import TestClient

from ivsa.api import app
from ivsa.core.topology import DeviceRole, TopologyNode
from ivsa.diff_engine import DriftReport
from ivsa.sip_parser import AuditSnapshot
from tests.conftest import requires_tshark
from tests.fixtures.snapshot_builder import kpi_report, snapshot

client = TestClient(app)


@requires_tshark
def test_analyze_endpoint_returns_snapshot(topology_scenario_pcap):
    with open(topology_scenario_pcap, "rb") as f:
        response = client.post(
            "/analyze", files={"pcap": ("topology_scenario.pcapng", f, "application/octet-stream")}
        )

    assert response.status_code == 200
    result = AuditSnapshot.model_validate(response.json())
    assert result.topology.node("10.10.0.1").role == DeviceRole.IPBX
    assert result.topology.node("10.10.0.50").role == DeviceRole.SIP_TERMINAL


@requires_tshark
def test_analyze_endpoint_returns_400_on_invalid_pcap():
    response = client.post(
        "/analyze", files={"pcap": ("not_a_pcap.pcapng", b"this is not a pcap file", "application/octet-stream")}
    )

    assert response.status_code == 400
    assert response.json()["error"] == "PcapParsingError"


def test_diff_endpoint_detects_ip_change():
    gateway_a = TopologyNode(
        ip="10.10.0.1", role=DeviceRole.IPBX, mac_address="aa:bb:cc:dd:ee:01", ports_observed=[5060]
    )
    gateway_b = TopologyNode(
        ip="10.10.0.2", role=DeviceRole.IPBX, mac_address="aa:bb:cc:dd:ee:01", ports_observed=[5060]
    )
    baseline = snapshot([gateway_a], [], kpi_report(90.0, 95.0, [503]))
    current = snapshot([gateway_b], [], kpi_report(90.0, 95.0, [503]))

    response = client.post(
        "/diff",
        json={
            "baseline": baseline.model_dump(mode="json"),
            "current": current.model_dump(mode="json"),
        },
    )

    assert response.status_code == 200
    result = DriftReport.model_validate(response.json())
    assert result.has_drift is True
    assert len(result.ip_changes) == 1
    assert result.ip_changes[0].old_ip == "10.10.0.1"
    assert result.ip_changes[0].new_ip == "10.10.0.2"


def test_diff_endpoint_returns_422_on_malformed_body():
    response = client.post("/diff", json={"baseline": {}, "current": {}})
    assert response.status_code == 422


def _fake_ollama_response(*args, **kwargs):
    class _Response:
        status_code = 200

        def raise_for_status(self) -> None:
            return None

        def json(self) -> dict[str, str]:
            return {"response": "Texte de synthèse simulé."}

    return _Response()


def test_report_endpoint_returns_markdown(monkeypatch):
    monkeypatch.setattr("ivsa.sip_analyzer_ai.requests.post", _fake_ollama_response)
    node = TopologyNode(ip="10.10.0.1", role=DeviceRole.IPBX, ports_observed=[5060])
    snap = snapshot([node], [], kpi_report(95.0, 95.0, []))

    response = client.post("/report", json={"snapshot": snap.model_dump(mode="json")})

    assert response.status_code == 200
    markdown = response.json()["markdown"]
    assert "Synthèse de l'Infrastructure" in markdown
    assert "Analyse de Performance & Conformité du Trunk" in markdown
    assert "Recommandations Techniques" in markdown


def test_report_endpoint_returns_502_on_ollama_connection_error(monkeypatch):
    def _raise(*args, **kwargs):
        raise requests.exceptions.ConnectionError("connection refused")

    monkeypatch.setattr("ivsa.sip_analyzer_ai.requests.post", _raise)
    node = TopologyNode(ip="10.10.0.1", role=DeviceRole.IPBX, ports_observed=[5060])
    snap = snapshot([node], [], kpi_report(95.0, 95.0, []))

    response = client.post("/report", json={"snapshot": snap.model_dump(mode="json")})

    assert response.status_code == 502
    assert response.json()["error"] == "OllamaError"


def test_report_endpoint_returns_504_on_ollama_timeout(monkeypatch):
    def _raise(*args, **kwargs):
        raise requests.exceptions.Timeout("timed out")

    monkeypatch.setattr("ivsa.sip_analyzer_ai.requests.post", _raise)
    node = TopologyNode(ip="10.10.0.1", role=DeviceRole.IPBX, ports_observed=[5060])
    snap = snapshot([node], [], kpi_report(95.0, 95.0, []))

    response = client.post("/report", json={"snapshot": snap.model_dump(mode="json")})

    assert response.status_code == 504
    assert response.json()["error"] == "OllamaError"
