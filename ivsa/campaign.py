"""CLI de campagne de tests d'interopérabilité Trunk SIP.

Exécute le plan de tests générique (`config/test_plan.yaml`) sur une ou
plusieurs captures réseau `.pcapng` et produit les livrables au format des
rapports de tests d'interopérabilité de référence (Markdown, Word, JSON),
ainsi qu'un guide de configuration générique optionnel.

    python -m ivsa.campaign \\
        --pcap appel_de_base.pcapng --pcap renvoi_transfert.pcapng \\
        --organization "Organisation" --operator "Opérateur X" \\
        --ipbx-vendor "IPBX Y" --ipbx-version 1.0 \\
        --codec-order G729,PCMA --dtmf-mode rfc4733 --fax-transport g711a \\
        --output-md rapport_interop.md --output-docx rapport_interop.docx \\
        --output-json campagne.json --guide-md guide_configuration.md \\
        --strict
"""

from __future__ import annotations

import argparse
import logging
import sys
from pathlib import Path
from typing import Any

from ivsa.core.campaign import (
    CampaignEnvironment,
    CampaignReport,
    CampaignVerdict,
    CaseStatus,
    TestPlan,
    run_campaign,
)
from ivsa.core.exceptions import IvsaError, SnapshotError
from ivsa.core.guide_builder import write_markdown_guide
from ivsa.core.interop_reporter import build_docx_report, write_markdown_report
from ivsa.core.models import OptionsKeepAlive, SipDialog, SipMessage

logger = logging.getLogger("ivsa.campaign")

_STATUS_GLYPHS = {
    CaseStatus.OK: "OK ",
    CaseStatus.NOK: "NOK",
    CaseStatus.NON_TESTE: " - ",
    CaseStatus.OBSERVATION: "OBS",
}


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ivsa.campaign",
        description=(
            "Exécute la campagne de tests d'interopérabilité Trunk SIP sur une ou plusieurs "
            "captures .pcapng et génère les rapports associés."
        ),
    )
    parser.add_argument(
        "--pcap",
        action="append",
        required=True,
        type=Path,
        help="Capture .pcapng à analyser (répétable pour agréger plusieurs captures).",
    )
    parser.add_argument("--plan", type=Path, default=None, help="Plan de tests YAML alternatif.")

    env_group = parser.add_argument_group("Environnement (injecté dans les rapports)")
    env_group.add_argument("--organization", default="Organisation", help="Nom de l'organisation.")
    env_group.add_argument("--tester", default="IVSA", help="Nom du testeur/analyste.")
    env_group.add_argument("--operator", default="Opérateur", help="Nom de l'opérateur du trunk.")
    env_group.add_argument("--trunk-type", default="Trunk SIP", help="Type de trunk (ex : Trunk SIP OTT).")
    env_group.add_argument("--ipbx-vendor", default="IPBX", help="Constructeur/éditeur de l'IPBX.")
    env_group.add_argument("--ipbx-version", default=None, help="Version de l'IPBX.")
    env_group.add_argument("--site", default=None, help="Site ou périmètre testé.")

    profile_group = parser.add_argument_group("Surcharges du profil de trunk")
    profile_group.add_argument(
        "--codec-order",
        default=None,
        help="Ordre de codecs imposé, séparés par des virgules (ex : G729,PCMA).",
    )
    profile_group.add_argument(
        "--dtmf-mode", choices=["rfc4733", "inband", "both"], default=None, help="Mode DTMF attendu."
    )
    profile_group.add_argument(
        "--fax-transport", choices=["g711a", "t38", "both"], default=None, help="Transport fax autorisé."
    )
    profile_group.add_argument(
        "--options-period", type=float, default=None, help="Périodicité attendue des OPTIONS (secondes)."
    )
    profile_group.add_argument(
        "--registration",
        choices=["required", "optional", "disabled"],
        default=None,
        help="Politique d'enregistrement SIP du trunk.",
    )
    profile_group.add_argument(
        "--emergency-numbers",
        default=None,
        help="Numéros d'urgence surveillés, séparés par des virgules.",
    )

    output_group = parser.add_argument_group("Livrables")
    output_group.add_argument("--output-md", type=Path, default=None, help="Rapport Markdown à générer.")
    output_group.add_argument("--output-docx", type=Path, default=None, help="Rapport Word à générer.")
    output_group.add_argument("--output-json", type=Path, default=None, help="Résultats JSON à générer.")
    output_group.add_argument(
        "--guide-md", type=Path, default=None, help="Guide de configuration Markdown à générer."
    )

    parser.add_argument(
        "--strict",
        action="store_true",
        help="Code de sortie 2 si la campagne est NON VALIDE (écart bloquant), 3 si VALIDE AVEC RÉSERVES.",
    )
    parser.add_argument("-v", "--verbose", action="store_true", help="Active les journaux de niveau DEBUG.")
    return parser


def _profile_overrides(args: argparse.Namespace) -> dict[str, Any]:
    overrides: dict[str, Any] = {}
    if args.codec_order:
        overrides["codec_order"] = [codec.strip() for codec in args.codec_order.split(",") if codec.strip()]
    if args.dtmf_mode:
        overrides["dtmf_mode"] = args.dtmf_mode
    if args.fax_transport:
        overrides["fax_transport"] = args.fax_transport
    if args.options_period is not None:
        overrides["options_keepalive"] = {"period_seconds": args.options_period}
    if args.registration:
        overrides["registration"] = args.registration
    if args.emergency_numbers:
        overrides["emergency_numbers"] = [
            number.strip() for number in args.emergency_numbers.split(",") if number.strip()
        ]
    return overrides


def _extract_captures(
    pcap_paths: list[Path],
) -> tuple[list[SipMessage], list[SipDialog], list[OptionsKeepAlive], object | None]:
    """Extrait et agrège messages/dialogues/keepalives de toutes les captures.

    Retourne également la topologie de la première capture (pour le guide de
    configuration). L'import du parseur est local : il requiert TShark, qui ne
    doit être exigé qu'au moment d'analyser réellement une capture.
    """

    from ivsa.core.parser import PcapAnalyzer
    from ivsa.core.topology import build_topology

    messages: list[SipMessage] = []
    dialogs: list[SipDialog] = []
    keepalives: list[OptionsKeepAlive] = []
    topology = None

    for pcap_path in pcap_paths:
        logger.info("Extraction des messages SIP depuis %s ...", pcap_path)
        analyzer = PcapAnalyzer(pcap_path)
        pcap_messages = analyzer.extract_sip_messages()
        pcap_dialogs = analyzer.build_dialogs(pcap_messages)
        keepalives.extend(analyzer.extract_keepalives(pcap_messages))
        messages.extend(pcap_messages)
        dialogs.extend(pcap_dialogs)
        if topology is None:
            flows = analyzer.extract_network_flows(pcap_messages)
            topology = build_topology(pcap_messages, flows, analyzer.mac_bindings())

    return messages, dialogs, keepalives, topology


def run(args: argparse.Namespace) -> CampaignReport:
    plan = TestPlan.from_yaml(args.plan) if args.plan else TestPlan.from_yaml()

    environment = CampaignEnvironment(
        organization=args.organization,
        tester=args.tester,
        operator=args.operator,
        trunk_type=args.trunk_type,
        ipbx_vendor=args.ipbx_vendor,
        ipbx_version=args.ipbx_version,
        site=args.site,
    )

    messages, dialogs, keepalives, topology = _extract_captures(args.pcap)

    logger.info(
        "Exécution du plan « %s » v%s (%d messages SIP, %d dialogues) ...",
        plan.metadata.plan_name,
        plan.metadata.plan_version,
        len(messages),
        len(dialogs),
    )
    report = run_campaign(
        messages=messages,
        dialogs=dialogs,
        keepalives=keepalives,
        plan=plan,
        profile_overrides=_profile_overrides(args),
        environment=environment,
        pcap_filenames=[path.name for path in args.pcap],
    )

    if args.output_json:
        try:
            args.output_json.parent.mkdir(parents=True, exist_ok=True)
            args.output_json.write_text(report.model_dump_json(indent=2), encoding="utf-8")
        except OSError as exc:
            raise SnapshotError(
                f"Impossible d'écrire les résultats JSON vers {args.output_json} : {exc}"
            ) from exc
        logger.info("Résultats JSON générés : %s", args.output_json)
    if args.output_md:
        write_markdown_report(report, args.output_md)
        logger.info("Rapport Markdown généré : %s", args.output_md)
    if args.output_docx:
        build_docx_report(report, args.output_docx)
        logger.info("Rapport Word généré : %s", args.output_docx)
    if args.guide_md:
        write_markdown_guide(
            environment, report.trunk_profile, args.guide_md, topology=topology, campaign=report
        )
        logger.info("Guide de configuration généré : %s", args.guide_md)

    return report


def _print_summary(report: CampaignReport) -> None:
    stats = report.stats
    print("=" * 88)
    print(
        f"Campagne d'interopérabilité — {report.plan_name} v{report.plan_version} — "
        f"verdict : {report.verdict.value}"
    )
    print(
        f"OK={stats.ok}  NOK={stats.nok}  OBSERVATION={stats.observation}  NON_TESTE={stats.non_teste}"
    )
    print("=" * 88)
    for category in report.categories:
        print(f"[{_STATUS_GLYPHS[category.status]}] {category.category_id:<4} {category.name}")
        for case in category.cases:
            print(f"    [{_STATUS_GLYPHS[case.status]}] {case.case_id:<7} {case.title}")
            if case.status in (CaseStatus.NOK, CaseStatus.OBSERVATION):
                print(f"            -> {case.summary}")
    print("=" * 88)


def main(argv: list[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)
    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )

    try:
        report = run(args)
    except IvsaError as exc:
        logger.error(str(exc))
        return 1
    except KeyboardInterrupt:
        logger.warning("Interrompu par l'utilisateur.")
        return 130

    _print_summary(report)

    if args.strict:
        if report.verdict == CampaignVerdict.NON_VALIDE:
            return 2
        if report.verdict == CampaignVerdict.VALIDE_AVEC_RESERVES:
            return 3
    return 0


if __name__ == "__main__":
    sys.exit(main())
