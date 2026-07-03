"""Agent d'audit IA — rapport Markdown généré par un modèle Ollama local.

Prend en entrée le dictionnaire JSON produit par `ivsa.sip_parser`
(topologie IPBX/terminaux, indicateurs de Trunk SIP, codes d'erreur, codecs)
et produit un rapport d'audit Markdown (`audit_report.md`) via un modèle
Ollama local (`gemma2:2b` par défaut sur `http://localhost:11434`).

Optimisation pour un modèle 2B : plutôt que de fournir le JSON brut et de
demander un rapport complet en une seule génération (peu fiable sur un
modèle de cette taille), le JSON est d'abord réduit en trois digests
factuels compacts calculés en Python, puis un appel Ollama ciblé et court
est fait par section du rapport. Aucune donnée chiffrée n'est laissée à
l'appréciation du modèle : celui-ci ne fait que la synthèse/diagnostic à
partir des digests fournis.

    python -m ivsa.sip_analyzer_ai --snapshot analyse.json --output audit_report.md
"""

from __future__ import annotations

import argparse
import json
import logging
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import requests

from ivsa.core.exceptions import IvsaError, OllamaError

logger = logging.getLogger("ivsa.sip_analyzer_ai")

_DEFAULT_MODEL = "gemma2:2b"
_DEFAULT_OLLAMA_URL = "http://localhost:11434/api/generate"
_REQUEST_TIMEOUT_SECONDS = 120

_SYSTEM_PROMPT = (
    "Tu es un ingénieur expert en téléphonie VoIP/SIP et en cybersécurité télécom, "
    "spécialisé dans l'audit de Trunks SIP opérateur et de parcs IPBX/terminaux. "
    "Le public est technique (ingénieurs réseau et téléphonie). Réponds uniquement "
    "en français, en Markdown simple (pas de titres de section, juste le corps de "
    "texte demandé), de façon factuelle, dense et concise. Appuie-toi exclusivement "
    "sur les données fournies, n'invente aucun chiffre. Pas de formule de politesse, "
    "pas de disclaimer, pas de langage marketing."
)

_SECTION_INSTRUCTIONS: dict[str, str] = {
    "infrastructure": (
        "Rédige la synthèse d'infrastructure VoIP à partir des équipements ci-dessous : "
        "identifie chaque équipement par son rôle (IPBX, terminal, SBC opérateur) et son "
        "empreinte (constructeur/modèle/firmware si connus), puis évalue en 3 à 5 phrases "
        "la cohérence globale du parc (homogène/hétérogène, empreintes non identifiées à "
        "surveiller, MAC absents).\n\n{digest}"
    ),
    "trunk": (
        "Rédige l'analyse de performance et de conformité du Trunk SIP à partir des données "
        "ci-dessous : commente les taux de succès INVITE/REGISTER, diagnostique la nature des "
        "codes d'erreur observés (ex : 401/403 = authentification, 404 = routage, "
        "503 = indisponibilité opérateur) et valide ou non la négociation des codecs SDP au "
        "regard des standards voix opérateur usuels (G.711, G.729, Opus).\n\n{digest}"
    ),
    "recommendations": (
        "À partir des constats ci-dessous, rédige une liste à puces Markdown de "
        "recommandations techniques concrètes et actionnables pour corriger les dérives, "
        "erreurs ou risques identifiés, de la plus critique à la moins critique. Une "
        "recommandation par puce.\n\n{digest}"
    ),
}


def _digest_infrastructure(snapshot: dict[str, Any]) -> str:
    metadata = snapshot.get("metadata", {})
    nodes = snapshot.get("topology", {}).get("nodes", [])

    lines = [
        f"Capture : {metadata.get('pcap_filename', 'inconnue')} "
        f"({metadata.get('total_sip_messages', 0)} messages SIP, "
        f"{metadata.get('total_sip_dialogs', 0)} dialogues).",
        "Équipements observés :",
    ]
    for node in nodes:
        fingerprint = node.get("fingerprint") or {}
        vendor = fingerprint.get("vendor")
        model = fingerprint.get("model")
        firmware = fingerprint.get("firmware")
        identity = vendor or "empreinte inconnue"
        if model:
            identity += f" {model}"
        if firmware:
            identity += f" (firmware {firmware})"
        lines.append(
            f"- {node.get('ip')} | rôle : {node.get('role')} | {identity} | "
            f"MAC : {node.get('mac_address') or 'non observé'}"
        )
    if not nodes:
        lines.append("- Aucun équipement identifié.")
    return "\n".join(lines)


def _digest_trunk_kpi(snapshot: dict[str, Any]) -> str:
    trunks = snapshot.get("topology", {}).get("trunks", [])
    kpi = snapshot.get("kpi", {})
    invite = kpi.get("invite", {})
    registration = kpi.get("registration", {})
    error_codes = kpi.get("error_codes", [])
    codecs = kpi.get("codecs", [])

    lines = ["Liens de Trunk SIP :"]
    for trunk in trunks:
        local = trunk.get("local_endpoint", {})
        remote = trunk.get("remote_endpoint", {})
        lines.append(
            f"- {local.get('ip')} <-> {remote.get('ip')}:{remote.get('port')} "
            f"({trunk.get('transport')})"
        )
    if not trunks:
        lines.append("- Aucun lien de Trunk identifié.")

    lines.append(
        f"INVITE : {invite.get('successful', 0)}/{invite.get('total_transactions', 0)} "
        f"réussis ({invite.get('success_rate_percent', 0)}%)."
    )
    lines.append(
        f"REGISTER : {registration.get('successful', 0)}/"
        f"{registration.get('total_transactions', 0)} réussis "
        f"({registration.get('success_rate_percent', 0)}%)."
    )

    lines.append("Codes d'erreur observés :")
    for entry in error_codes:
        lines.append(
            f"- {entry.get('status_code')} {entry.get('reason_phrase') or ''} : "
            f"{entry.get('count')} occurrence(s)"
        )
    if not error_codes:
        lines.append("- Aucun code d'erreur observé.")

    lines.append("Codecs négociés (SDP) :")
    for entry in codecs:
        lines.append(f"- {entry.get('encoding_name')} : {entry.get('occurrences')} occurrence(s)")
    if not codecs:
        lines.append("- Aucun codec négocié observé.")

    return "\n".join(lines)


def _call_ollama(
    system_prompt: str,
    user_prompt: str,
    *,
    model: str,
    base_url: str,
) -> str:
    payload = {
        "model": model,
        "system": system_prompt,
        "prompt": user_prompt,
        "stream": False,
        "options": {"temperature": 0.2, "num_predict": 400},
    }

    logger.info(
        "Envoi à Ollama (modèle=%s, url=%s, prompt=%d caractères) ...",
        model, base_url, len(user_prompt),
    )
    started_at = time.monotonic()
    try:
        response = requests.post(base_url, json=payload, timeout=_REQUEST_TIMEOUT_SECONDS)
        response.raise_for_status()
    except requests.exceptions.ConnectionError as exc:
        raise OllamaError(
            f"Impossible de joindre Ollama sur {base_url}. "
            "Vérifiez qu'il est démarré (`ollama serve`) et que le modèle est disponible "
            "(`ollama pull gemma2:2b`)."
        ) from exc
    except requests.exceptions.Timeout as exc:
        raise OllamaError(
            f"Ollama n'a pas répondu dans le délai imparti ({_REQUEST_TIMEOUT_SECONDS}s)."
        ) from exc
    except requests.exceptions.HTTPError as exc:
        raise OllamaError(
            f"Ollama a retourné une erreur HTTP {response.status_code} : {response.text}"
        ) from exc

    elapsed_seconds = time.monotonic() - started_at
    try:
        data = response.json()
    except ValueError as exc:
        raise OllamaError("Réponse d'Ollama illisible (JSON invalide).") from exc

    text = str(data.get("response", "")).strip()
    logger.info("Réponse reçue en %.1fs (%d caractères).", elapsed_seconds, len(text))
    if not text:
        raise OllamaError("Réponse vide reçue d'Ollama.")
    return text


def build_audit_report(
    snapshot: dict[str, Any],
    *,
    model: str = _DEFAULT_MODEL,
    base_url: str = _DEFAULT_OLLAMA_URL,
) -> str:
    """Génère le rapport d'audit Markdown complet à partir d'un instantané JSON."""

    infra_digest = _digest_infrastructure(snapshot)
    trunk_digest = _digest_trunk_kpi(snapshot)
    combined_digest = f"{infra_digest}\n\n{trunk_digest}"

    sections: dict[str, str] = {}
    for key in ("infrastructure", "trunk", "recommendations"):
        digest = combined_digest if key == "recommendations" else (
            infra_digest if key == "infrastructure" else trunk_digest
        )
        logger.info("Génération de la section '%s' ...", key)
        prompt = _SECTION_INSTRUCTIONS[key].format(digest=digest)
        sections[key] = _call_ollama(_SYSTEM_PROMPT, prompt, model=model, base_url=base_url)

    metadata = snapshot.get("metadata", {})
    generated_at = datetime.now(timezone.utc).isoformat(timespec="seconds")

    return (
        "# Rapport d'audit IA — Trunk SIP\n\n"
        f"Capture analysée : `{metadata.get('pcap_filename', 'inconnue')}`  \n"
        f"Généré le : {generated_at}  \n"
        f"Modèle IA : `{model}`\n\n"
        "## Synthèse de l'Infrastructure\n\n"
        f"{sections['infrastructure']}\n\n"
        "## Analyse de Performance & Conformité du Trunk\n\n"
        f"{sections['trunk']}\n\n"
        "## Recommandations Techniques\n\n"
        f"{sections['recommendations']}\n"
    )


def _load_snapshot(path: Path) -> dict[str, Any]:
    if not path.is_file():
        raise OllamaError(f"Instantané JSON introuvable : {path}")
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise OllamaError(f"Instantané JSON invalide ({path}) : {exc}") from exc


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ivsa.sip_analyzer_ai",
        description=(
            "Génère un rapport d'audit Markdown à partir d'un instantané JSON "
            "(ivsa.sip_parser) via un modèle Ollama local."
        ),
    )
    parser.add_argument(
        "--snapshot", required=True, type=Path, help="JSON produit par ivsa.sip_parser."
    )
    parser.add_argument(
        "--output", type=Path, default=Path("audit_report.md"), help="Rapport Markdown à générer."
    )
    parser.add_argument("--model", default=_DEFAULT_MODEL, help="Modèle Ollama à utiliser.")
    parser.add_argument(
        "--ollama-url", default=_DEFAULT_OLLAMA_URL, help="URL de l'API Ollama (/api/generate)."
    )
    parser.add_argument("-v", "--verbose", action="store_true", help="Active les journaux de niveau DEBUG.")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)
    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )

    try:
        snapshot = _load_snapshot(args.snapshot)
        report = build_audit_report(snapshot, model=args.model, base_url=args.ollama_url)
        args.output.write_text(report, encoding="utf-8")
    except IvsaError as exc:
        logger.error(str(exc))
        return 1

    logger.info("Rapport d'audit IA généré : %s", args.output)
    return 0


if __name__ == "__main__":
    sys.exit(main())
