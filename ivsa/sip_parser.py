"""Extraction d'une capture réseau `.pcapng` vers un JSON structuré.

Combine le moteur de parsing réseau (`core.parser`), la cartographie de
topologie VoIP (`core.topology`) et le calcul des indicateurs clés
(`core.kpi`) en un seul instantané (`AuditSnapshot`) : identification des
IPBX/terminaux SIP, mapping du Trunk SIP vers l'opérateur, taux de succès
INVITE/REGISTER, volumétrie des codes d'erreur et codecs négociés.

    python -m ivsa.sip_parser --pcap capture_trunk.pcapng --output analyse.json
"""

from __future__ import annotations

import argparse
import sys
from datetime import datetime, timezone
from pathlib import Path

from pydantic import BaseModel

from ivsa.core.exceptions import IvsaError, SnapshotError
from ivsa.core.kpi import KpiReport, build_kpi_report
from ivsa.core.parser import PcapAnalyzer
from ivsa.core.topology import VoipTopology, build_topology


class SnapshotMetadata(BaseModel):
    pcap_filename: str
    analysis_timestamp: datetime
    total_packets_captured: int
    total_sip_messages: int
    total_sip_dialogs: int


class AuditSnapshot(BaseModel):
    """Instantané complet d'une capture : métadonnées, topologie et KPI."""

    metadata: SnapshotMetadata
    topology: VoipTopology
    kpi: KpiReport


def analyze_pcap(pcap_path: str | Path) -> AuditSnapshot:
    analyzer = PcapAnalyzer(pcap_path)

    messages = analyzer.extract_sip_messages()
    dialogs = analyzer.build_dialogs(messages)
    flows = analyzer.extract_network_flows(messages)
    mac_bindings = analyzer.mac_bindings()

    topology = build_topology(messages, flows, mac_bindings)
    kpi = build_kpi_report(dialogs, messages)

    metadata = SnapshotMetadata(
        pcap_filename=Path(pcap_path).name,
        analysis_timestamp=datetime.now(timezone.utc),
        total_packets_captured=analyzer.total_frame_count(),
        total_sip_messages=len(messages),
        total_sip_dialogs=len(dialogs),
    )
    return AuditSnapshot(metadata=metadata, topology=topology, kpi=kpi)


def _write_snapshot(snapshot: AuditSnapshot, output_path: Path) -> None:
    try:
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(snapshot.model_dump_json(indent=2), encoding="utf-8")
    except OSError as exc:
        raise SnapshotError(f"Impossible d'écrire l'instantané JSON vers {output_path} : {exc}") from exc


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ivsa.sip_parser",
        description="Analyse une capture .pcapng et produit un JSON structuré (topologie + KPI).",
    )
    parser.add_argument("--pcap", required=True, type=Path, help="Chemin de la capture .pcapng à analyser.")
    parser.add_argument(
        "--output", type=Path, default=None, help="Chemin du fichier JSON de sortie (stdout si omis)."
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    try:
        snapshot = analyze_pcap(args.pcap)
        if args.output:
            _write_snapshot(snapshot, args.output)
        else:
            print(snapshot.model_dump_json(indent=2))
    except IvsaError as exc:
        print(f"Erreur : {exc}", file=sys.stderr)
        return 1

    return 0


if __name__ == "__main__":
    sys.exit(main())
