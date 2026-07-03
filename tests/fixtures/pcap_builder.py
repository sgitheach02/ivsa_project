"""Générateurs de captures `.pcapng` synthétiques pour les tests IVSA.

Chaque scénario reproduit fidèlement un écart documenté dans la base de
connaissances documentaire (guides et rapports de tests d'interopérabilité de
Trunks SIP opérateur) afin que les
tests valident le comportement réel attendu du moteur de règles, plutôt que
des cas purement artificiels.
"""

from __future__ import annotations

from pathlib import Path

from scapy.all import Ether, IP, UDP, wrpcap

_T0 = 1_782_900_000.0


def _sip_packet(src: str, dst: str, sport: int, dport: int, payload: str, at: float):
    packet = Ether() / IP(src=src, dst=dst) / UDP(sport=sport, dport=dport) / payload.encode()
    packet.time = at
    return packet


def build_referred_by_leak_and_bad_order(base_time: float = _T0) -> list:
    """Reproduit le Rapport Asterisk §5.1/§5.2 : en-tête `Referred-By` exposant
    une IP LAN privée, méthodes SIP non STAS dans `Allow`, et ordre de codec
    non conforme (PCMA avant G729)."""

    invite = (
        "INVITE sip:0100000002@203.0.113.10 SIP/2.0\r\n"
        "Via: SIP/2.0/UDP 198.51.100.20:5060;branch=z9hG4bK1\r\n"
        "From: <sip:0100000001@198.51.100.20>;tag=t1\r\n"
        "To: <sip:0100000002@203.0.113.10>\r\n"
        "Call-ID: call-1\r\nCSeq: 1 INVITE\r\n"
        "Allow: OPTIONS, REGISTER, SUBSCRIBE, NOTIFY, PUBLISH, INVITE, ACK, BYE, CANCEL, "
        "UPDATE, PRACK, MESSAGE, INFO, REFER\r\n"
        "Referred-By: <sip:1001@10.10.0.5>\r\n"
        "Max-Forwards: 70\r\nContent-Type: application/sdp\r\nContent-Length: 200\r\n\r\n"
        "v=0\r\no=- 1 1 IN IP4 198.51.100.20\r\ns=-\r\nc=IN IP4 198.51.100.20\r\nt=0 0\r\n"
        "m=audio 32010 RTP/AVP 8 18 101\r\na=rtpmap:8 PCMA/8000\r\na=rtpmap:18 G729/8000\r\n"
        "a=rtpmap:101 telephone-event/8000\r\na=ptime:20\r\n"
    )
    resp200 = (
        "SIP/2.0 200 OK\r\nVia: SIP/2.0/UDP 198.51.100.20:5060;branch=z9hG4bK1\r\n"
        "From: <sip:0100000001@198.51.100.20>;tag=t1\r\nTo: <sip:0100000002@203.0.113.10>;tag=t1b\r\n"
        "Call-ID: call-1\r\nCSeq: 1 INVITE\r\nContent-Length: 0\r\n\r\n"
    )
    bye = (
        "BYE sip:0100000002@203.0.113.10 SIP/2.0\r\nVia: SIP/2.0/UDP 198.51.100.20:5060;branch=z9hG4bK2\r\n"
        "From: <sip:0100000001@198.51.100.20>;tag=t1\r\nTo: <sip:0100000002@203.0.113.10>;tag=t1b\r\n"
        "Call-ID: call-1\r\nCSeq: 2 BYE\r\nContent-Length: 0\r\n\r\n"
    )
    resp200_bye = (
        "SIP/2.0 200 OK\r\nVia: SIP/2.0/UDP 198.51.100.20:5060;branch=z9hG4bK2\r\n"
        "From: <sip:0100000001@198.51.100.20>;tag=t1\r\nTo: <sip:0100000002@203.0.113.10>;tag=t1b\r\n"
        "Call-ID: call-1\r\nCSeq: 2 BYE\r\nContent-Length: 0\r\n\r\n"
    )

    return [
        _sip_packet("198.51.100.20", "203.0.113.10", 5060, 5060, invite, base_time),
        _sip_packet("203.0.113.10", "198.51.100.20", 5060, 5060, resp200, base_time + 0.05),
        _sip_packet("198.51.100.20", "203.0.113.10", 5060, 5060, bye, base_time + 30),
        _sip_packet("203.0.113.10", "198.51.100.20", 5060, 5060, resp200_bye, base_time + 30.01),
        # Flux RTP résiduel après la clôture BYE (Rapport Asterisk §6).
        Ether()
        / IP(src="198.51.100.20", dst="203.0.113.10")
        / UDP(sport=32010, dport=50048)
        / bytes(180),
    ]


def build_masked_call_missing_pai(base_time: float = _T0 + 60) -> list:
    """Appel masqué (Privacy: id) sans P-Asserted-Identity — non conforme au
    Rapport OXO §5.3 / Rapport Asterisk §5.3 qui exigent le PAI en complément."""

    invite = (
        "INVITE sip:0100000003@203.0.113.10 SIP/2.0\r\nVia: SIP/2.0/UDP 198.51.100.20:5060;branch=z9hG4bK3\r\n"
        "From: Anonymous <sip:anonymous@anonymous.invalid>;tag=t2\r\nTo: <sip:0100000003@203.0.113.10>\r\n"
        "Call-ID: call-2\r\nCSeq: 1 INVITE\r\nPrivacy: id\r\nContent-Length: 0\r\n\r\n"
    )
    resp486 = (
        "SIP/2.0 486 Busy Here\r\nVia: SIP/2.0/UDP 198.51.100.20:5060;branch=z9hG4bK3\r\n"
        "From: Anonymous <sip:anonymous@anonymous.invalid>;tag=t2\r\nTo: <sip:0100000003@203.0.113.10>;tag=t2b\r\n"
        "Call-ID: call-2\r\nCSeq: 99 INVITE\r\nContent-Length: 0\r\n\r\n"
    )
    return [
        _sip_packet("198.51.100.20", "203.0.113.10", 5060, 5060, invite, base_time),
        # CSeq 99 orphelin : aucune transaction INVITE correspondante -> écart RFC 3261.
        _sip_packet("203.0.113.10", "198.51.100.20", 5060, 5060, resp486, base_time + 0.05),
    ]


def build_masked_call_compliant(base_time: float = _T0 + 120) -> list:
    """Appel masqué conforme : PAI et Privacy corrects (Rapport OXO §5.3)."""

    invite = (
        "INVITE sip:0100000004@203.0.113.10 SIP/2.0\r\nVia: SIP/2.0/UDP 198.51.100.20:5060;branch=z9hG4bK4\r\n"
        "From: Anonymous <sip:anonymous@anonymous.invalid>;tag=t3\r\nTo: <sip:0100000004@203.0.113.10>\r\n"
        "Call-ID: call-3\r\nCSeq: 1 INVITE\r\nPrivacy: id\r\n"
        "P-Asserted-Identity: <sip:0100000005@198.51.100.20>\r\nContent-Length: 0\r\n\r\n"
    )
    resp200 = (
        "SIP/2.0 200 OK\r\nVia: SIP/2.0/UDP 198.51.100.20:5060;branch=z9hG4bK4\r\n"
        "From: Anonymous <sip:anonymous@anonymous.invalid>;tag=t3\r\nTo: <sip:0100000004@203.0.113.10>;tag=t3b\r\n"
        "Call-ID: call-3\r\nCSeq: 1 INVITE\r\nContent-Length: 0\r\n\r\n"
    )
    return [
        _sip_packet("198.51.100.20", "203.0.113.10", 5060, 5060, invite, base_time),
        _sip_packet("203.0.113.10", "198.51.100.20", 5060, 5060, resp200, base_time + 0.05),
    ]


def build_fax_t38_negotiation(base_time: float = _T0 + 180) -> list:
    """Négociation fax T.38 sur le Trunk OTT — non supportée (Guide OXO
    §Paramétrage des fax)."""

    invite = (
        "INVITE sip:fax@203.0.113.10 SIP/2.0\r\nVia: SIP/2.0/UDP 10.10.0.5:5060;branch=z9hG4bK5\r\n"
        "From: <sip:0100000001@10.10.0.5>;tag=t4\r\nTo: <sip:fax@203.0.113.10>\r\n"
        "Call-ID: call-4\r\nCSeq: 1 INVITE\r\nContent-Type: application/sdp\r\nContent-Length: 220\r\n\r\n"
        "v=0\r\no=- 1 1 IN IP4 10.10.0.5\r\ns=-\r\nc=IN IP4 10.10.0.5\r\nt=0 0\r\n"
        "m=image 32012 udptl t38\r\n"
    )
    return [_sip_packet("10.10.0.5", "203.0.113.10", 5060, 5060, invite, base_time)]


def build_options_keepalive(base_time: float = _T0 + 240, count: int = 3, period: float = 60.0) -> list:
    """Séquence de supervision SIP OPTIONS toutes les 60s (Rapport OXO §5.5)."""

    packets = []
    for index in range(count):
        options = (
            f"OPTIONS sip:203.0.113.10 SIP/2.0\r\nVia: SIP/2.0/UDP 198.51.100.20:5060;branch=z9hG4bKo{index}\r\n"
            f"From: <sip:trunk@198.51.100.20>;tag=o{index}\r\nTo: <sip:203.0.113.10>\r\n"
            f"Call-ID: options-{index}\r\nCSeq: 1 OPTIONS\r\nContent-Length: 0\r\n\r\n"
        )
        packets.append(
            _sip_packet(
                "198.51.100.20", "203.0.113.10", 5060, 5060, options, base_time + index * period
            )
        )
    return packets


def build_topology_scenario(base_time: float = _T0 + 300) -> list:
    """IPBX Asterisk (10.10.0.1), terminal Yealink T46S (10.10.0.50) et SBC
    opérateur (203.0.113.20) : un `REGISTER` réussi, un `INVITE` de Trunk en
    échec (503), utilisés pour valider `core.topology` et `core.kpi`."""

    register = (
        "REGISTER sip:10.10.0.1 SIP/2.0\r\nVia: SIP/2.0/UDP 10.10.0.50:5060;branch=z9hG4bKr1\r\n"
        "From: <sip:1001@10.10.0.1>;tag=r1\r\nTo: <sip:1001@10.10.0.1>\r\n"
        "Call-ID: reg-1\r\nCSeq: 1 REGISTER\r\n"
        "User-Agent: Yealink SIP-T46S 66.85.0.5\r\nContent-Length: 0\r\n\r\n"
    )
    register_ok = (
        "SIP/2.0 200 OK\r\nVia: SIP/2.0/UDP 10.10.0.50:5060;branch=z9hG4bKr1\r\n"
        "From: <sip:1001@10.10.0.1>;tag=r1\r\nTo: <sip:1001@10.10.0.1>;tag=r1b\r\n"
        "Call-ID: reg-1\r\nCSeq: 1 REGISTER\r\n"
        "Server: Asterisk PBX 20.5.2\r\nContent-Length: 0\r\n\r\n"
    )
    invite = (
        "INVITE sip:0100000009@203.0.113.20 SIP/2.0\r\nVia: SIP/2.0/UDP 10.10.0.1:5060;branch=z9hG4bKt1\r\n"
        "From: <sip:0100000001@10.10.0.1>;tag=t9\r\nTo: <sip:0100000009@203.0.113.20>\r\n"
        "Call-ID: trunk-1\r\nCSeq: 1 INVITE\r\nContent-Type: application/sdp\r\nContent-Length: 150\r\n\r\n"
        "v=0\r\no=- 1 1 IN IP4 10.10.0.1\r\ns=-\r\nc=IN IP4 10.10.0.1\r\nt=0 0\r\n"
        "m=audio 40000 RTP/AVP 8\r\na=rtpmap:8 PCMA/8000\r\n"
    )
    service_unavailable = (
        "SIP/2.0 503 Service Unavailable\r\nVia: SIP/2.0/UDP 10.10.0.1:5060;branch=z9hG4bKt1\r\n"
        "From: <sip:0100000001@10.10.0.1>;tag=t9\r\nTo: <sip:0100000009@203.0.113.20>;tag=t9b\r\n"
        "Call-ID: trunk-1\r\nCSeq: 1 INVITE\r\nContent-Length: 0\r\n\r\n"
    )
    return [
        _sip_packet("10.10.0.50", "10.10.0.1", 5060, 5060, register, base_time),
        _sip_packet("10.10.0.1", "10.10.0.50", 5060, 5060, register_ok, base_time + 0.05),
        _sip_packet("10.10.0.1", "203.0.113.20", 5060, 5060, invite, base_time + 1),
        _sip_packet("203.0.113.20", "10.10.0.1", 5060, 5060, service_unavailable, base_time + 1.05),
    ]


def build_full_scenario() -> list:
    """Agrège l'ensemble des scénarios ci-dessus pour un test d'intégration
    couvrant chacune des dix règles du référentiel IVSA."""

    packets = []
    packets += build_referred_by_leak_and_bad_order()
    packets += build_masked_call_missing_pai()
    packets += build_masked_call_compliant()
    packets += build_fax_t38_negotiation()
    packets += build_options_keepalive()
    return packets


def write_pcap(path: Path, packets: list) -> Path:
    wrpcap(str(path), packets)
    return path
