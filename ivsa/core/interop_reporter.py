"""Génération des livrables d'une campagne d'interopérabilité.

Produit, à partir d'un `CampaignReport`, deux livrables suivant la structure
canonique des rapports de tests d'interopérabilité de la base documentaire
(entièrement génériques, sans mention de constructeur/opérateur/société —
ces informations proviennent exclusivement de `CampaignEnvironment`) :

- un rapport Markdown (`build_markdown_report`) ;
- un rapport Microsoft Word (`build_docx_report`, python-docx).

Structure commune : Introduction, Environnement de test (profil de trunk),
Tests d'interopérabilité par catégorie (Scénario / Résultats / Problèmes
rencontrés / Analyse et recommandation), Conclusion (verdict), Références.
"""

from __future__ import annotations

from pathlib import Path

from ivsa.core.campaign import (
    CampaignReport,
    CampaignVerdict,
    CaseResult,
    CaseStatus,
    CategoryResult,
)
from ivsa.core.exceptions import ReportGenerationError

_STATUS_LABELS: dict[CaseStatus, str] = {
    CaseStatus.OK: "OK",
    CaseStatus.NOK: "NOK",
    CaseStatus.NON_TESTE: "Non testé",
    CaseStatus.OBSERVATION: "Observation",
}

_VERDICT_SENTENCES: dict[CampaignVerdict, str] = {
    CampaignVerdict.VALIDE: (
        "L'ensemble des fonctionnalités testées est conforme pour cette validation du trunk."
    ),
    CampaignVerdict.VALIDE_AVEC_RESERVES: (
        "Les fonctionnalités testées sont globalement conformes ; des points d'attention "
        "non bloquants ont toutefois été observés et sont détaillés dans ce rapport."
    ),
    CampaignVerdict.NON_VALIDE: (
        "Des écarts bloquants ont été observés : la validation du trunk ne peut pas être "
        "prononcée en l'état."
    ),
    CampaignVerdict.NON_EVALUABLE: (
        "La capture fournie ne permet pas d'évaluer les fonctionnalités du plan de tests "
        "(aucun scénario observable)."
    ),
}


def _profile_rows(report: CampaignReport) -> list[tuple[str, str]]:
    profile = report.trunk_profile
    keepalive = profile.options_keepalive
    return [
        ("Transport", profile.transport),
        (
            "Keep-Alive par message SIP OPTIONS",
            f"{'Activé' if keepalive.expected else 'Désactivé'} — période {keepalive.period_seconds:.0f}s "
            f"(tolérance ±{keepalive.tolerance_seconds:.0f}s)",
        ),
        ("Enregistrement SIP", {"required": "Obligatoire", "disabled": "Désactivé"}.get(profile.registration, "Facultatif")),
        ("Codecs (ordre de priorité)", ", ".join(profile.codec_order) or "—"),
        ("DTMF", {"rfc4733": "Hors-bande (RFC 4733)", "inband": "Inband", "both": "Hors-bande ou inband"}.get(profile.dtmf_mode, profile.dtmf_mode)),
        ("Transport fax", {"g711a": "G.711A uniquement", "t38": "T.38", "both": "T.38 ou G.711A"}.get(profile.fax_transport, profile.fax_transport)),
        ("Méthodes SIP autorisées", ", ".join(profile.allowed_methods) or "—"),
    ]


def _environment_rows(report: CampaignReport) -> list[tuple[str, str]]:
    env = report.environment
    rows = [
        ("Organisation", env.organization),
        ("Testeur / analyste", env.tester),
        ("IPBX", f"{env.ipbx_vendor}{f' {env.ipbx_version}' if env.ipbx_version else ''}"),
        ("Opérateur", env.operator),
        ("Type de trunk", env.trunk_type),
    ]
    if env.site:
        rows.append(("Site", env.site))
    rows.append(("Capture(s) analysée(s)", ", ".join(report.pcap_filenames) or "—"))
    return rows


def _category_analysis(category: CategoryResult) -> str:
    if category.status == CaseStatus.NON_TESTE:
        return (
            "Cette catégorie n'a pas pu être évaluée : aucun scénario correspondant n'est "
            "observable dans la ou les captures fournies."
        )
    parts: list[str] = []
    for case in category.problems:
        if case.recommendation:
            parts.append(case.recommendation.strip())
    for case in category.observations:
        parts.append(f"{case.summary.strip()}")
    if not parts:
        return "Aucun écart observé sur cette catégorie."
    return " ".join(parts)


def _case_problem_lines(case: CaseResult) -> list[str]:
    lines = [f"{case.case_id} — {case.title} : {case.summary}"]
    lines.extend(f"  • {item}" for item in case.evidence)
    return lines


# -----------------------------------------------------------------------------
# Markdown
# -----------------------------------------------------------------------------


def build_markdown_report(report: CampaignReport) -> str:
    env = report.environment
    stats = report.stats
    lines: list[str] = []
    push = lines.append

    push(
        f"# Rapport des tests et validation d'interopérabilité — "
        f"{env.ipbx_vendor}{f' {env.ipbx_version}' if env.ipbx_version else ''} / {env.operator}"
    )
    push("")
    push(f"Généré le : {report.generated_at.isoformat(timespec='seconds')}  ")
    push(f"Plan de tests : {report.plan_name} v{report.plan_version}")
    push("")

    push("## 1. Introduction")
    push("")
    push(
        f"Le présent document rapporte les tests de validation de l'IPBX {env.ipbx_vendor}"
        f"{f' {env.ipbx_version}' if env.ipbx_version else ''}, interconnecté via un "
        f"{env.trunk_type} à la plateforme de l'opérateur {env.operator}. "
        "Les contrôles ont été exécutés automatiquement sur les captures réseau fournies."
    )
    push("")

    push("## 2. Environnement de test")
    push("")
    push("| Paramètre | Valeur |")
    push("| --- | --- |")
    for label, value in _environment_rows(report):
        push(f"| {label} | {value} |")
    push("")
    push("### 2.1 Caractéristiques du trunk SIP (profil attendu)")
    push("")
    push("| Option | Valeur |")
    push("| --- | --- |")
    for label, value in _profile_rows(report):
        push(f"| {label} | {value} |")
    push("")
    push("### 2.2 Catégories de fonctionnalités testées")
    push("")
    for category in report.categories:
        push(f"- {category.name} — **{_STATUS_LABELS[category.status]}**")
    push("")

    push("## 3. Tests d'interopérabilité")
    push("")
    for index, category in enumerate(report.categories, 1):
        push(f"### 3.{index} {category.name}")
        push("")
        push("#### Scénario de test")
        push("")
        push(category.scenario.strip() or "—")
        push("")
        push("#### Résultats")
        push("")
        push("| Cas | Intitulé | Verdict | Constat |")
        push("| --- | --- | --- | --- |")
        for case in category.cases:
            push(
                f"| {case.case_id} | {case.title} | {_STATUS_LABELS[case.status]} | "
                f"{case.summary.replace('|', '/')} |"
            )
        push("")
        push("#### Problèmes rencontrés")
        push("")
        if category.problems:
            for case in category.problems:
                for line in _case_problem_lines(case):
                    push(line if line.startswith("  ") else f"- {line}")
        else:
            push("Aucun.")
        push("")
        push("#### Analyse et recommandation")
        push("")
        push(_category_analysis(category))
        push("")

    push("## 4. Conclusion")
    push("")
    push(_VERDICT_SENTENCES[report.verdict])
    push("")
    push("| | |")
    push("| --- | --- |")
    push(f"| **PRODUIT TESTÉ** | {env.ipbx_vendor}{f' {env.ipbx_version}' if env.ipbx_version else ''} |")
    push(f"| **RÉSULTAT DES TESTS** | **{report.verdict.value}** |")
    push(
        f"| Synthèse | {stats.ok} OK · {stats.nok} NOK · {stats.observation} observation(s) · "
        f"{stats.non_teste} non testé(s) |"
    )
    push("")

    if report.references:
        push("## 5. Références")
        push("")
        push("| Référence | Document |")
        push("| --- | --- |")
        for ref in report.references:
            push(f"| {ref.reference} | {ref.document} |")
        push("")

    return "\n".join(lines)


def write_markdown_report(report: CampaignReport, output_path: str | Path) -> Path:
    output_path = Path(output_path)
    try:
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(build_markdown_report(report), encoding="utf-8")
    except OSError as exc:
        raise ReportGenerationError(
            f"Impossible d'écrire le rapport Markdown vers {output_path} : {exc}"
        ) from exc
    return output_path


# -----------------------------------------------------------------------------
# Microsoft Word (python-docx)
# -----------------------------------------------------------------------------


def build_docx_report(report: CampaignReport, output_path: str | Path) -> Path:
    try:
        from docx import Document
        from docx.enum.text import WD_ALIGN_PARAGRAPH
        from docx.shared import Pt
    except ImportError as exc:  # pragma: no cover - dépendance d'exécution
        raise ReportGenerationError(
            "python-docx est requis pour générer le rapport Word (pip install python-docx)."
        ) from exc

    env = report.environment
    stats = report.stats
    output_path = Path(output_path)

    document = Document()

    title = document.add_heading(
        "Rapport des tests et validation d'interopérabilité", level=0
    )
    title.alignment = WD_ALIGN_PARAGRAPH.CENTER
    subtitle = document.add_paragraph(
        f"IPBX {env.ipbx_vendor}{f' {env.ipbx_version}' if env.ipbx_version else ''} "
        f"— {env.trunk_type} {env.operator}"
    )
    subtitle.alignment = WD_ALIGN_PARAGRAPH.CENTER
    meta = document.add_paragraph(
        f"{env.organization} — généré le {report.generated_at.strftime('%d/%m/%Y %H:%M UTC')} "
        f"— plan {report.plan_name} v{report.plan_version}"
    )
    meta.alignment = WD_ALIGN_PARAGRAPH.CENTER
    for run in meta.runs:
        run.font.size = Pt(9)

    def add_table(rows: list[tuple[str, str]], header: tuple[str, str] | None = None) -> None:
        table = document.add_table(rows=0, cols=2)
        table.style = "Light Grid Accent 1"
        if header:
            cells = table.add_row().cells
            cells[0].text, cells[1].text = header
            for cell in cells:
                for paragraph in cell.paragraphs:
                    for run in paragraph.runs:
                        run.font.bold = True
        for label, value in rows:
            cells = table.add_row().cells
            cells[0].text, cells[1].text = str(label), str(value)

    document.add_heading("1. Introduction", level=1)
    document.add_paragraph(
        f"Le présent document rapporte les tests de validation de l'IPBX {env.ipbx_vendor}"
        f"{f' {env.ipbx_version}' if env.ipbx_version else ''}, interconnecté via un "
        f"{env.trunk_type} à la plateforme de l'opérateur {env.operator}. Les contrôles ont été "
        "exécutés automatiquement sur les captures réseau fournies."
    )

    document.add_heading("2. Environnement de test", level=1)
    add_table(_environment_rows(report), header=("Paramètre", "Valeur"))
    document.add_heading("2.1 Caractéristiques du trunk SIP (profil attendu)", level=2)
    add_table(_profile_rows(report), header=("Option", "Valeur"))
    document.add_heading("2.2 Catégories de fonctionnalités testées", level=2)
    add_table(
        [(category.name, _STATUS_LABELS[category.status]) for category in report.categories],
        header=("Catégorie", "Résultat"),
    )

    document.add_heading("3. Tests d'interopérabilité", level=1)
    for index, category in enumerate(report.categories, 1):
        document.add_heading(f"3.{index} {category.name}", level=2)

        document.add_heading("Scénario de test", level=3)
        document.add_paragraph(category.scenario.strip() or "—")

        document.add_heading("Résultats", level=3)
        table = document.add_table(rows=1, cols=4)
        table.style = "Light Grid Accent 1"
        headers = ("Cas", "Intitulé", "Verdict", "Constat")
        for cell, text in zip(table.rows[0].cells, headers):
            cell.text = text
            for paragraph in cell.paragraphs:
                for run in paragraph.runs:
                    run.font.bold = True
        for case in category.cases:
            cells = table.add_row().cells
            cells[0].text = case.case_id
            cells[1].text = case.title
            cells[2].text = _STATUS_LABELS[case.status]
            cells[3].text = case.summary

        document.add_heading("Problèmes rencontrés", level=3)
        if category.problems:
            for case in category.problems:
                document.add_paragraph(
                    f"{case.case_id} — {case.title} : {case.summary}", style="List Bullet"
                )
                for item in case.evidence:
                    document.add_paragraph(item, style="List Bullet 2")
        else:
            document.add_paragraph("Aucun.")

        document.add_heading("Analyse et recommandation", level=3)
        document.add_paragraph(_category_analysis(category))

    document.add_heading("4. Conclusion", level=1)
    document.add_paragraph(_VERDICT_SENTENCES[report.verdict])
    add_table(
        [
            ("PRODUIT TESTÉ", f"{env.ipbx_vendor}{f' {env.ipbx_version}' if env.ipbx_version else ''}"),
            ("RÉSULTAT DES TESTS", report.verdict.value),
            (
                "Synthèse",
                f"{stats.ok} OK · {stats.nok} NOK · {stats.observation} observation(s) · "
                f"{stats.non_teste} non testé(s)",
            ),
        ]
    )

    if report.references:
        document.add_heading("5. Références", level=1)
        add_table(
            [(ref.reference, ref.document) for ref in report.references],
            header=("Référence", "Document"),
        )

    try:
        output_path.parent.mkdir(parents=True, exist_ok=True)
        document.save(str(output_path))
    except OSError as exc:
        raise ReportGenerationError(
            f"Impossible d'écrire le rapport Word vers {output_path} : {exc}"
        ) from exc
    return output_path
