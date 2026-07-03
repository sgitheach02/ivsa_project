"""Constructeurs d'`AuditSnapshot` synthétiques pour les tests IVSA.

Contrairement à `pcap_builder.py`, ces instantanés sont construits directement
en Pydantic (sans passer par pyshark/tshark), pour tester `core.diff_engine`
et l'API sur des scénarios de dérive précis sans dépendance à TShark.
"""

from __future__ import annotations

from datetime import datetime, timezone

from ivsa.core.kpi import ErrorCodeCount, KpiReport, MethodStats
from ivsa.core.models import NetworkEndpoint
from ivsa.core.topology import TopologyNode, TrunkLink, VoipTopology
from ivsa.sip_parser import AuditSnapshot, SnapshotMetadata


def endpoint(ip: str, port: int = 5060) -> NetworkEndpoint:
    return NetworkEndpoint(ip=ip, port=port)


def snapshot(nodes: list[TopologyNode], trunks: list[TrunkLink], kpi: KpiReport) -> AuditSnapshot:
    return AuditSnapshot(
        metadata=SnapshotMetadata(
            pcap_filename="capture.pcapng",
            analysis_timestamp=datetime.now(timezone.utc),
            total_packets_captured=10,
            total_sip_messages=4,
            total_sip_dialogs=2,
        ),
        topology=VoipTopology(nodes=nodes, trunks=trunks),
        kpi=kpi,
    )


def kpi_report(invite_rate: float, register_rate: float, error_codes: list[int]) -> KpiReport:
    return KpiReport(
        invite=MethodStats(
            method="INVITE", total_transactions=10, successful=int(invite_rate / 10),
            failed=10 - int(invite_rate / 10), success_rate_percent=invite_rate,
        ),
        registration=MethodStats(
            method="REGISTER", total_transactions=10, successful=int(register_rate / 10),
            failed=10 - int(register_rate / 10), success_rate_percent=register_rate,
        ),
        error_codes=[ErrorCodeCount(status_code=code, count=1) for code in error_codes],
        codecs=[],
    )
