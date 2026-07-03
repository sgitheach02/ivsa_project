"""Détection de dérives entre deux instantanés JSON produits par `sip_parser`.

Compare une capture de référence (baseline) à une capture courante et
signale : nouveaux équipements, équipements disparus, changement d'IP ou de
MAC d'un équipement déjà connu, changement de firmware/`User-Agent`, ajout ou
retrait d'un pair de Trunk SIP opérateur, et dérive des KPI (taux de succès
INVITE/REGISTER, nouveaux codes d'erreur).

    python -m ivsa.diff_engine --baseline capture_j1.json --current capture_j2.json
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from pydantic import BaseModel, Field

from ivsa.core.exceptions import IvsaError, SnapshotError
from ivsa.core.kpi import KpiReport
from ivsa.core.topology import DeviceRole, TopologyNode, TrunkLink
from ivsa.sip_parser import AuditSnapshot


class IpChange(BaseModel):
    device_key: str
    role: DeviceRole
    old_ip: str
    new_ip: str


class MacChange(BaseModel):
    ip: str
    old_mac: str
    new_mac: str


class FingerprintChange(BaseModel):
    ip: str
    field: str
    old_value: str | None
    new_value: str | None


class TrunkChange(BaseModel):
    kind: str
    local_ip: str
    remote_ip: str
    remote_port: int
    transport: str


class KpiDrift(BaseModel):
    invite_success_rate_delta: float
    registration_success_rate_delta: float
    new_error_codes: list[int] = Field(default_factory=list)


class DriftReport(BaseModel):
    new_devices: list[TopologyNode] = Field(default_factory=list)
    removed_devices: list[TopologyNode] = Field(default_factory=list)
    ip_changes: list[IpChange] = Field(default_factory=list)
    mac_changes: list[MacChange] = Field(default_factory=list)
    fingerprint_changes: list[FingerprintChange] = Field(default_factory=list)
    trunk_changes: list[TrunkChange] = Field(default_factory=list)
    kpi_drift: KpiDrift

    @property
    def has_drift(self) -> bool:
        return bool(
            self.new_devices
            or self.removed_devices
            or self.ip_changes
            or self.mac_changes
            or self.fingerprint_changes
            or self.trunk_changes
        )


def _role_counts(nodes: list[TopologyNode]) -> dict[DeviceRole, int]:
    counts: dict[DeviceRole, int] = {}
    for node in nodes:
        counts[node.role] = counts.get(node.role, 0) + 1
    return counts


_SINGLETON_ROLES = (DeviceRole.IPBX, DeviceRole.SBC_OPERATOR)


def _device_key(node: TopologyNode, role_counts: dict[DeviceRole, int]) -> tuple:
    """Clé d'identité stable d'un équipement entre deux captures.

    La clé ne doit jamais dépendre de l'attribut qu'on cherche justement à
    détecter comme ayant dérivé (IP ou MAC), sous peine de rendre ce type de
    dérive structurellement indétectable. Ordre de priorité :

    1. Empreinte vendeur/modèle (`User-Agent`/`Server`) : le signal le plus
       stable, indépendant de l'IP et du MAC.
    2. Rôle IPBX/SBC opérateur lorsqu'un seul équipement de ce rôle est
       observé dans la capture (cas typique d'un audit de Trunk SIP mono-site
       : une seule passerelle IPBX, un seul pair opérateur) : permet de
       détecter aussi bien une dérive d'IP que de MAC sur "la" passerelle.
    3. Adresse MAC : détecte une dérive d'IP mais pas de MAC (par
       construction) pour un équipement sans empreinte ni rôle singleton.
    4. IP en dernier recours : ne détecte ni dérive d'IP ni de MAC pour cet
       équipement, qui apparaîtra alors comme "retiré" puis "nouveau".
    """

    if node.fingerprint:
        return ("fingerprint", node.role.value, node.fingerprint.vendor, node.fingerprint.model)
    if node.role in _SINGLETON_ROLES and role_counts.get(node.role, 0) == 1:
        return ("role", node.role.value)
    if node.mac_address:
        return ("mac", node.mac_address)
    return ("ip", node.role.value, node.ip)


def _index_nodes(nodes: list[TopologyNode]) -> dict[tuple, TopologyNode]:
    role_counts = _role_counts(nodes)
    return {_device_key(node, role_counts): node for node in nodes}


def _diff_devices(
    nodes_a: dict[tuple, TopologyNode], nodes_b: dict[tuple, TopologyNode]
) -> tuple[list[TopologyNode], list[TopologyNode], list[IpChange], list[MacChange], list[FingerprintChange]]:
    new_devices = [node for key, node in nodes_b.items() if key not in nodes_a]
    removed_devices = [node for key, node in nodes_a.items() if key not in nodes_b]

    ip_changes: list[IpChange] = []
    mac_changes: list[MacChange] = []
    fingerprint_changes: list[FingerprintChange] = []

    for key, node_a in nodes_a.items():
        node_b = nodes_b.get(key)
        if node_b is None:
            continue

        if node_a.ip != node_b.ip:
            ip_changes.append(
                IpChange(device_key=str(key), role=node_b.role, old_ip=node_a.ip, new_ip=node_b.ip)
            )
        if node_a.mac_address and node_b.mac_address and node_a.mac_address != node_b.mac_address:
            mac_changes.append(
                MacChange(ip=node_b.ip, old_mac=node_a.mac_address, new_mac=node_b.mac_address)
            )
        if node_a.fingerprint and node_b.fingerprint:
            for field in ("vendor", "model", "firmware"):
                old_value = getattr(node_a.fingerprint, field)
                new_value = getattr(node_b.fingerprint, field)
                if old_value != new_value:
                    fingerprint_changes.append(
                        FingerprintChange(
                            ip=node_b.ip, field=field, old_value=old_value, new_value=new_value
                        )
                    )

    return new_devices, removed_devices, ip_changes, mac_changes, fingerprint_changes


def _trunk_key(link: TrunkLink) -> tuple:
    return (str(link.remote_endpoint.ip), link.remote_endpoint.port, link.transport.value)


def _diff_trunks(trunks_a: list[TrunkLink], trunks_b: list[TrunkLink]) -> list[TrunkChange]:
    by_key_a = {_trunk_key(link): link for link in trunks_a}
    by_key_b = {_trunk_key(link): link for link in trunks_b}

    changes: list[TrunkChange] = []
    for key, link in by_key_b.items():
        if key not in by_key_a:
            changes.append(
                TrunkChange(
                    kind="added",
                    local_ip=str(link.local_endpoint.ip),
                    remote_ip=str(link.remote_endpoint.ip),
                    remote_port=link.remote_endpoint.port,
                    transport=link.transport.value,
                )
            )
    for key, link in by_key_a.items():
        if key not in by_key_b:
            changes.append(
                TrunkChange(
                    kind="removed",
                    local_ip=str(link.local_endpoint.ip),
                    remote_ip=str(link.remote_endpoint.ip),
                    remote_port=link.remote_endpoint.port,
                    transport=link.transport.value,
                )
            )
    return changes


def _diff_kpi(kpi_a: KpiReport, kpi_b: KpiReport) -> KpiDrift:
    codes_a = {entry.status_code for entry in kpi_a.error_codes}
    codes_b = {entry.status_code for entry in kpi_b.error_codes}
    return KpiDrift(
        invite_success_rate_delta=round(
            kpi_b.invite.success_rate_percent - kpi_a.invite.success_rate_percent, 2
        ),
        registration_success_rate_delta=round(
            kpi_b.registration.success_rate_percent - kpi_a.registration.success_rate_percent, 2
        ),
        new_error_codes=sorted(codes_b - codes_a),
    )


def diff_snapshots(baseline: AuditSnapshot, current: AuditSnapshot) -> DriftReport:
    nodes_a = _index_nodes(baseline.topology.nodes)
    nodes_b = _index_nodes(current.topology.nodes)

    new_devices, removed_devices, ip_changes, mac_changes, fingerprint_changes = _diff_devices(
        nodes_a, nodes_b
    )

    return DriftReport(
        new_devices=new_devices,
        removed_devices=removed_devices,
        ip_changes=ip_changes,
        mac_changes=mac_changes,
        fingerprint_changes=fingerprint_changes,
        trunk_changes=_diff_trunks(baseline.topology.trunks, current.topology.trunks),
        kpi_drift=_diff_kpi(baseline.kpi, current.kpi),
    )


def _load_snapshot(path: Path) -> AuditSnapshot:
    if not path.is_file():
        raise SnapshotError(f"Instantané JSON introuvable : {path}")
    try:
        return AuditSnapshot.model_validate_json(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise SnapshotError(f"Instantané JSON invalide ({path}) : {exc}") from exc


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ivsa.diff_engine",
        description="Compare deux instantanés JSON (sip_parser) et signale les dérives de topologie/KPI.",
    )
    parser.add_argument(
        "--baseline", required=True, type=Path, help="JSON de référence (capture A / antérieure)."
    )
    parser.add_argument(
        "--current", required=True, type=Path, help="JSON courant à comparer (capture B / plus récente)."
    )
    parser.add_argument(
        "--output", type=Path, default=None, help="Chemin du rapport de dérive JSON (stdout si omis)."
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    try:
        baseline = _load_snapshot(args.baseline)
        current = _load_snapshot(args.current)
        report = diff_snapshots(baseline, current)
    except IvsaError as exc:
        print(f"Erreur : {exc}", file=sys.stderr)
        return 1

    payload = report.model_dump_json(indent=2)
    if args.output:
        args.output.write_text(payload, encoding="utf-8")
    else:
        print(payload)

    return 2 if report.has_drift else 0


if __name__ == "__main__":
    sys.exit(main())
