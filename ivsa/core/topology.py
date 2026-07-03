"""Cartographie de la topologie VoIP (IPBX, terminaux SIP, Trunk opérateur).

Construit, à partir des `SipMessage`/`NetworkFlow` déjà extraits par
`core.parser`, une vue synthétique des équipements observés sur la capture :
identification IPBX/terminaux par empreinte d'en-tête `User-Agent`/`Server`,
rôle réseau déduit du comportement SIP (émetteur/registrar de REGISTER), et
mapping des flux du Trunk SIP entre l'IPBX/SBC local et l'opérateur.
"""

from __future__ import annotations

import re
from enum import Enum

from pydantic import BaseModel, Field

from ivsa.core.models import NetworkEndpoint, NetworkFlow, SipMessage, Transport


class DeviceRole(str, Enum):
    IPBX = "IPBX"
    SIP_TERMINAL = "Terminal SIP"
    SBC_OPERATOR = "SBC / Opérateur"
    UNKNOWN = "Inconnu"


class DeviceKind(str, Enum):
    IPBX = "ipbx"
    TERMINAL = "terminal"


class DeviceFingerprint(BaseModel):
    """Empreinte déduite d'un en-tête `User-Agent` ou `Server` SIP."""

    vendor: str
    model: str | None = None
    firmware: str | None = None
    raw_header: str


class _FingerprintRule(BaseModel):
    pattern: str
    vendor: str
    kind: DeviceKind
    model_group: str | None = None
    firmware_group: str | None = None


# Table d'empreintes des IPBX et terminaux SIP les plus courants, appliquée
# aux en-têtes `User-Agent` (terminaux/IPBX émetteurs) et `Server` (IPBX
# répondeurs). L'ordre est significatif : les motifs les plus spécifiques
# sont testés avant les motifs génériques.
_FINGERPRINT_RULES: list[_FingerprintRule] = [
    _FingerprintRule(
        pattern=r"Asterisk\s*PBX\s*(?P<firmware>[\w.\-]+)",
        vendor="Asterisk",
        kind=DeviceKind.IPBX,
        firmware_group="firmware",
    ),
    _FingerprintRule(
        pattern=r"FPBX-(?P<firmware>[\w.\-]+)",
        vendor="FreePBX (Asterisk)",
        kind=DeviceKind.IPBX,
        firmware_group="firmware",
    ),
    _FingerprintRule(
        pattern=r"3CXPhoneSystem\s*(?P<firmware>[\w.\-]+)",
        vendor="3CX",
        kind=DeviceKind.IPBX,
        firmware_group="firmware",
    ),
    _FingerprintRule(
        pattern=r"OmniPCX\s*(?P<model>Enterprise|Office)\D*(?P<firmware>[\d.]+)?",
        vendor="Alcatel-Lucent Enterprise",
        kind=DeviceKind.IPBX,
        model_group="model",
        firmware_group="firmware",
    ),
    _FingerprintRule(
        pattern=r"Avaya[\s_]+(?:one-X\s*Deskphone\s*Edition[\s_]+)?(?P<model>[A-Za-z]*\d{3,4}\w*)",
        vendor="Avaya",
        kind=DeviceKind.TERMINAL,
        model_group="model",
    ),
    _FingerprintRule(
        pattern=r"Yealink\s+(?:SIP-)?(?P<model>[A-Za-z]?\d[\w-]*)\s+(?P<firmware>[\d.]+)?",
        vendor="Yealink",
        kind=DeviceKind.TERMINAL,
        model_group="model",
        firmware_group="firmware",
    ),
    _FingerprintRule(
        pattern=r"Cisco[- ]?(?:CP)?[- ]?(?P<model>\d{4}\w*)",
        vendor="Cisco",
        kind=DeviceKind.TERMINAL,
        model_group="model",
    ),
    _FingerprintRule(
        pattern=r"[Pp]olycom[/_-]?(?:SoundPointIP-SPIP_)?(?P<model>[\w]+)[-_/](?P<firmware>[\d.]+)",
        vendor="Polycom",
        kind=DeviceKind.TERMINAL,
        model_group="model",
        firmware_group="firmware",
    ),
    _FingerprintRule(
        pattern=r"snom(?P<model>\w+)-(?P<firmware>[\d.]+)",
        vendor="Snom",
        kind=DeviceKind.TERMINAL,
        model_group="model",
        firmware_group="firmware",
    ),
    _FingerprintRule(
        pattern=r"Grandstream\s+(?P<model>[\w.]+)\s+(?P<firmware>[\d.]+)",
        vendor="Grandstream",
        kind=DeviceKind.TERMINAL,
        model_group="model",
        firmware_group="firmware",
    ),
    _FingerprintRule(
        pattern=r"Mitel[\s-]?(?P<model>\d{3,4}\w*)",
        vendor="Mitel",
        kind=DeviceKind.TERMINAL,
        model_group="model",
    ),
]

_COMPILED_RULES: list[tuple[re.Pattern[str], _FingerprintRule]] = [
    (re.compile(rule.pattern, re.IGNORECASE), rule) for rule in _FINGERPRINT_RULES
]


def fingerprint_header(header_value: str) -> tuple[DeviceFingerprint, DeviceKind] | None:
    """Applique la table d'empreintes à un en-tête `User-Agent`/`Server` brut.

    Retourne `None` si l'en-tête ne correspond à aucun motif connu, auquel
    cas l'équipement reste classé `DeviceRole.UNKNOWN` (mais tout de même
    présent dans la topologie, avec son en-tête brut conservé pour audit).
    """

    for compiled, rule in _COMPILED_RULES:
        match = compiled.search(header_value)
        if not match:
            continue
        groups = match.groupdict()
        model = groups.get(rule.model_group) if rule.model_group else None
        firmware = groups.get(rule.firmware_group) if rule.firmware_group else None
        return (
            DeviceFingerprint(
                vendor=rule.vendor,
                model=model.strip() if model else None,
                firmware=firmware.strip() if firmware else None,
                raw_header=header_value,
            ),
            rule.kind,
        )
    return None


class TopologyNode(BaseModel):
    """Un équipement VoIP identifié sur la capture (IPBX, terminal, SBC opérateur)."""

    ip: str
    role: DeviceRole
    fingerprint: DeviceFingerprint | None = None
    mac_address: str | None = None
    ports_observed: list[int] = Field(default_factory=list)
    is_private_ip: bool = True


class TrunkLink(BaseModel):
    """Un flux de signalisation SIP entre un IPBX/SBC local et un pair opérateur."""

    local_endpoint: NetworkEndpoint
    remote_endpoint: NetworkEndpoint
    transport: Transport
    frame_numbers: list[int] = Field(default_factory=list)


class VoipTopology(BaseModel):
    nodes: list[TopologyNode] = Field(default_factory=list)
    trunks: list[TrunkLink] = Field(default_factory=list)

    def node(self, ip: str) -> TopologyNode | None:
        return next((n for n in self.nodes if n.ip == ip), None)


def _is_private(ip: str) -> bool:
    try:
        from ipaddress import ip_address

        return ip_address(ip).is_private
    except ValueError:
        return True


def build_topology(
    messages: list[SipMessage],
    flows: list[NetworkFlow],
    mac_bindings: dict[str, str] | None = None,
) -> VoipTopology:
    """Construit la topologie VoIP observée sur une capture.

    Règles de classification, dans cet ordre de priorité :

    1. Empreinte `User-Agent`/`Server` reconnue -> rôle IPBX ou Terminal SIP
       selon la nature de l'équipement identifié.
    2. Émetteur d'un `REGISTER` -> Terminal SIP (client de l'enregistrement).
    3. Destinataire d'un `REGISTER` -> IPBX (registrar).
    4. Pair de signalisation SIP direct d'un IPBX identifié, sans être
       lui-même IPBX ni terminal -> SBC / Opérateur (extrémité distante du
       Trunk). Le statut privé/public de l'IP (`is_private_ip`) est reporté
       à titre informatif mais n'entre pas dans cette règle : les captures de
       test de ce projet utilisent volontairement des plages de
       documentation RFC 5737 (203.0.113.0/24, 198.51.100.0/24) pour
       simuler l'opérateur, plages que Python classe comme privées.
    5. À défaut : Inconnu.
    """

    mac_bindings = mac_bindings or {}
    fingerprints: dict[str, tuple[DeviceFingerprint, DeviceKind]] = {}
    registers_from: set[str] = set()
    registers_to: set[str] = set()
    ports_by_ip: dict[str, set[int]] = {}

    for message in messages:
        for endpoint in (message.source, message.destination):
            ports_by_ip.setdefault(str(endpoint.ip), set()).add(endpoint.port)

        for header_value in (message.user_agent, message.server):
            if not header_value:
                continue
            ip = str(message.source.ip)
            if ip in fingerprints:
                continue
            result = fingerprint_header(header_value)
            if result is not None:
                fingerprints[ip] = result

        if message.is_request and message.method == "REGISTER":
            registers_from.add(str(message.source.ip))
            registers_to.add(str(message.destination.ip))

    ipbx_ips = {ip for ip, (_, kind) in fingerprints.items() if kind == DeviceKind.IPBX} | registers_to
    terminal_ips = {
        ip for ip, (_, kind) in fingerprints.items() if kind == DeviceKind.TERMINAL
    } | registers_from
    terminal_ips -= ipbx_ips

    sip_signaling_partners: dict[str, set[str]] = {}
    for flow in flows:
        if flow.purpose.value != "sip":
            continue
        sip_signaling_partners.setdefault(str(flow.local_endpoint.ip), set()).add(
            str(flow.remote_endpoint.ip)
        )
        sip_signaling_partners.setdefault(str(flow.remote_endpoint.ip), set()).add(
            str(flow.local_endpoint.ip)
        )

    all_ips = set(ports_by_ip)
    nodes: list[TopologyNode] = []
    for ip in sorted(all_ips):
        fingerprint = fingerprints.get(ip, (None, None))[0]
        if ip in ipbx_ips:
            role = DeviceRole.IPBX
        elif ip in terminal_ips:
            role = DeviceRole.SIP_TERMINAL
        elif sip_signaling_partners.get(ip, set()) & ipbx_ips:
            role = DeviceRole.SBC_OPERATOR
        else:
            role = DeviceRole.UNKNOWN

        nodes.append(
            TopologyNode(
                ip=ip,
                role=role,
                fingerprint=fingerprint,
                mac_address=mac_bindings.get(ip),
                ports_observed=sorted(ports_by_ip[ip]),
                is_private_ip=_is_private(ip),
            )
        )

    trunks: list[TrunkLink] = []
    seen_trunk_keys: set[tuple] = set()
    for flow in flows:
        if flow.purpose.value != "sip":
            continue
        local_ip = str(flow.local_endpoint.ip)
        remote_ip = str(flow.remote_endpoint.ip)
        if local_ip in ipbx_ips and remote_ip not in ipbx_ips and remote_ip not in terminal_ips:
            key = (local_ip, remote_ip, flow.remote_endpoint.port, flow.protocol.value)
            if key in seen_trunk_keys:
                continue
            seen_trunk_keys.add(key)
            trunks.append(
                TrunkLink(
                    local_endpoint=flow.local_endpoint,
                    remote_endpoint=flow.remote_endpoint,
                    transport=flow.protocol,
                    frame_numbers=flow.frame_numbers,
                )
            )

    return VoipTopology(nodes=nodes, trunks=trunks)
