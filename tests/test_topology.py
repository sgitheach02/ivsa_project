from __future__ import annotations

from datetime import datetime, timezone

from ivsa.core.models import FlowPurpose, NetworkEndpoint, NetworkFlow, SipMessage, Transport
from ivsa.core.topology import DeviceRole, build_topology, fingerprint_header


def _endpoint(ip: str, port: int = 5060) -> NetworkEndpoint:
    return NetworkEndpoint(ip=ip, port=port)


def _message(**overrides) -> SipMessage:
    defaults = dict(
        frame_number=1,
        timestamp=datetime.now(timezone.utc),
        transport=Transport.UDP,
        is_request=True,
        call_id="call-1",
    )
    defaults.update(overrides)
    return SipMessage(**defaults)


def test_fingerprint_header_identifies_asterisk_ipbx():
    result = fingerprint_header("Asterisk PBX 20.5.2")
    assert result is not None
    fingerprint, kind = result
    assert fingerprint.vendor == "Asterisk"
    assert fingerprint.firmware == "20.5.2"
    assert kind.value == "ipbx"


def test_fingerprint_header_identifies_yealink_terminal():
    result = fingerprint_header("Yealink SIP-T46S 66.85.0.5")
    assert result is not None
    fingerprint, kind = result
    assert fingerprint.vendor == "Yealink"
    assert fingerprint.model == "T46S"
    assert kind.value == "terminal"


def test_fingerprint_header_identifies_avaya_terminal():
    result = fingerprint_header("Avaya one-X Deskphone Edition 9630 CS Rel 6.5.4")
    assert result is not None
    fingerprint, kind = result
    assert fingerprint.vendor == "Avaya"
    assert fingerprint.model == "9630"
    assert kind.value == "terminal"


def test_fingerprint_header_returns_none_for_unknown_agent():
    assert fingerprint_header("SomeUnknownDevice/1.0") is None


def test_build_topology_classifies_ipbx_terminal_and_operator_sbc():
    ipbx_ep = _endpoint("10.10.0.1")
    terminal_ep = _endpoint("10.10.0.50")
    operator_ep = _endpoint("203.0.113.20")

    messages = [
        _message(
            frame_number=1,
            source=terminal_ep,
            destination=ipbx_ep,
            method="REGISTER",
            call_id="reg-1",
            user_agent="Yealink SIP-T46S 66.85.0.5",
        ),
        _message(
            frame_number=2,
            source=ipbx_ep,
            destination=terminal_ep,
            is_request=False,
            status_code=200,
            call_id="reg-1",
            server="Asterisk PBX 20.5.2",
        ),
        _message(
            frame_number=3,
            source=ipbx_ep,
            destination=operator_ep,
            method="INVITE",
            call_id="trunk-1",
        ),
        _message(
            frame_number=4,
            source=operator_ep,
            destination=ipbx_ep,
            is_request=False,
            status_code=503,
            call_id="trunk-1",
        ),
    ]
    flows = [
        NetworkFlow(
            protocol=Transport.UDP,
            purpose=FlowPurpose.SIP_SIGNALING,
            local_endpoint=ipbx_ep,
            remote_endpoint=operator_ep,
            frame_numbers=[3, 4],
        )
    ]

    topology = build_topology(messages, flows, mac_bindings={"10.10.0.50": "aa:bb:cc:dd:ee:01"})

    ipbx_node = topology.node("10.10.0.1")
    terminal_node = topology.node("10.10.0.50")
    operator_node = topology.node("203.0.113.20")

    assert ipbx_node.role == DeviceRole.IPBX
    assert ipbx_node.fingerprint.vendor == "Asterisk"

    assert terminal_node.role == DeviceRole.SIP_TERMINAL
    assert terminal_node.fingerprint.vendor == "Yealink"
    assert terminal_node.mac_address == "aa:bb:cc:dd:ee:01"

    assert operator_node.role == DeviceRole.SBC_OPERATOR

    assert len(topology.trunks) == 1
    trunk = topology.trunks[0]
    assert str(trunk.local_endpoint.ip) == "10.10.0.1"
    assert str(trunk.remote_endpoint.ip) == "203.0.113.20"
    assert trunk.transport == Transport.UDP
