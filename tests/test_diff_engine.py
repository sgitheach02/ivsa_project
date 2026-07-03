from __future__ import annotations

from ivsa.core.models import Transport
from ivsa.core.topology import DeviceFingerprint, DeviceRole, TopologyNode, TrunkLink
from ivsa.diff_engine import diff_snapshots
from tests.fixtures.snapshot_builder import endpoint as _endpoint
from tests.fixtures.snapshot_builder import kpi_report as _kpi
from tests.fixtures.snapshot_builder import snapshot as _snapshot


def test_diff_snapshots_detects_gateway_ip_change_via_singleton_ipbx_role():
    gateway_a = TopologyNode(
        ip="10.10.0.1", role=DeviceRole.IPBX, mac_address="aa:bb:cc:dd:ee:01", ports_observed=[5060]
    )
    gateway_b = TopologyNode(
        ip="10.10.0.2", role=DeviceRole.IPBX, mac_address="aa:bb:cc:dd:ee:01", ports_observed=[5060]
    )

    baseline = _snapshot([gateway_a], [], _kpi(90.0, 95.0, [503]))
    current = _snapshot([gateway_b], [], _kpi(90.0, 95.0, [503]))

    report = diff_snapshots(baseline, current)

    assert report.has_drift is True
    assert len(report.ip_changes) == 1
    assert report.ip_changes[0].old_ip == "10.10.0.1"
    assert report.ip_changes[0].new_ip == "10.10.0.2"
    assert not report.new_devices
    assert not report.removed_devices


def test_diff_snapshots_detects_mac_change_and_new_terminal():
    ipbx = TopologyNode(
        ip="10.10.0.1", role=DeviceRole.IPBX, mac_address="aa:bb:cc:dd:ee:01", ports_observed=[5060]
    )
    ipbx_new_mac = TopologyNode(
        ip="10.10.0.1", role=DeviceRole.IPBX, mac_address="aa:bb:cc:dd:ee:99", ports_observed=[5060]
    )
    new_terminal = TopologyNode(
        ip="10.10.0.60",
        role=DeviceRole.SIP_TERMINAL,
        fingerprint=DeviceFingerprint(vendor="Yealink", model="T46S", raw_header="Yealink SIP-T46S 66.85.0.5"),
        ports_observed=[5060],
    )

    baseline = _snapshot([ipbx], [], _kpi(90.0, 95.0, []))
    current = _snapshot([ipbx_new_mac, new_terminal], [], _kpi(90.0, 95.0, []))

    report = diff_snapshots(baseline, current)

    assert len(report.mac_changes) == 1
    assert report.mac_changes[0].old_mac == "aa:bb:cc:dd:ee:01"
    assert report.mac_changes[0].new_mac == "aa:bb:cc:dd:ee:99"

    assert len(report.new_devices) == 1
    assert report.new_devices[0].ip == "10.10.0.60"


def test_diff_snapshots_detects_firmware_change_and_trunk_change():
    terminal_a = TopologyNode(
        ip="10.10.0.50",
        role=DeviceRole.SIP_TERMINAL,
        fingerprint=DeviceFingerprint(vendor="Yealink", model="T46S", firmware="66.85.0.5", raw_header="x"),
        ports_observed=[5060],
    )
    terminal_b = TopologyNode(
        ip="10.10.0.50",
        role=DeviceRole.SIP_TERMINAL,
        fingerprint=DeviceFingerprint(vendor="Yealink", model="T46S", firmware="66.86.0.20", raw_header="y"),
        ports_observed=[5060],
    )

    trunk_a = TrunkLink(
        local_endpoint=_endpoint("10.10.0.1"), remote_endpoint=_endpoint("203.0.113.20"), transport=Transport.UDP
    )
    trunk_b = TrunkLink(
        local_endpoint=_endpoint("10.10.0.1"), remote_endpoint=_endpoint("203.0.113.30"), transport=Transport.UDP
    )

    baseline = _snapshot([terminal_a], [trunk_a], _kpi(95.0, 95.0, []))
    current = _snapshot([terminal_b], [trunk_b], _kpi(70.0, 95.0, [503]))

    report = diff_snapshots(baseline, current)

    assert len(report.fingerprint_changes) == 1
    assert report.fingerprint_changes[0].field == "firmware"
    assert report.fingerprint_changes[0].old_value == "66.85.0.5"
    assert report.fingerprint_changes[0].new_value == "66.86.0.20"

    kinds = {(c.kind, c.remote_ip) for c in report.trunk_changes}
    assert ("removed", "203.0.113.20") in kinds
    assert ("added", "203.0.113.30") in kinds

    assert report.kpi_drift.invite_success_rate_delta == -25.0
    assert report.kpi_drift.new_error_codes == [503]


def test_diff_snapshots_no_drift_on_identical_topology():
    node = TopologyNode(ip="10.10.0.1", role=DeviceRole.IPBX, ports_observed=[5060])
    baseline = _snapshot([node], [], _kpi(95.0, 95.0, []))
    current = _snapshot([node], [], _kpi(95.0, 95.0, []))

    report = diff_snapshots(baseline, current)

    assert report.has_drift is False
