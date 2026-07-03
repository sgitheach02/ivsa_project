from __future__ import annotations

from ivsa.core.topology import DeviceRole
from ivsa.diff_engine import diff_snapshots
from ivsa.sip_parser import AuditSnapshot, analyze_pcap
from tests.conftest import requires_tshark


@requires_tshark
def test_analyze_pcap_builds_topology_and_kpi(topology_scenario_pcap):
    snapshot = analyze_pcap(topology_scenario_pcap)

    ipbx = snapshot.topology.node("10.10.0.1")
    terminal = snapshot.topology.node("10.10.0.50")
    operator = snapshot.topology.node("203.0.113.20")

    assert ipbx.role == DeviceRole.IPBX
    assert ipbx.fingerprint.vendor == "Asterisk"
    assert terminal.role == DeviceRole.SIP_TERMINAL
    assert terminal.fingerprint.vendor == "Yealink"
    assert operator.role == DeviceRole.SBC_OPERATOR

    assert snapshot.kpi.registration.total_transactions == 1
    assert snapshot.kpi.registration.successful == 1
    assert snapshot.kpi.invite.total_transactions == 1
    assert snapshot.kpi.invite.failed == 1
    assert any(e.status_code == 503 for e in snapshot.kpi.error_codes)
    assert any(c.encoding_name == "PCMA" for c in snapshot.kpi.codecs)


@requires_tshark
def test_snapshot_round_trips_through_json_and_diffs_cleanly(topology_scenario_pcap, tmp_path):
    snapshot = analyze_pcap(topology_scenario_pcap)
    json_path = tmp_path / "snapshot.json"
    json_path.write_text(snapshot.model_dump_json(), encoding="utf-8")

    reloaded = AuditSnapshot.model_validate_json(json_path.read_text(encoding="utf-8"))
    report = diff_snapshots(reloaded, reloaded)

    assert report.has_drift is False
