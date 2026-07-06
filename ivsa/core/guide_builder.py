"""Génération d'un guide de configuration Trunk SIP générique.

Produit un guide Markdown suivant la structure canonique des guides de
configuration d'interconnexion Trunk SIP OTT de la base documentaire, sans
aucune mention de constructeur, d'opérateur ou de société : les identités
proviennent de `CampaignEnvironment`, les caractéristiques attendues du
`TrunkProfile`, et les éléments observés (équipements, liens de trunk) de la
topologie extraite de la capture lorsque celle-ci est fournie.

Les valeurs propres à chaque déploiement (adresses des SBC opérateur, IP
publique du client, tranche SDA, NDI...) sont volontairement laissées sous
forme de champs à compléter, comme dans les guides de référence.
"""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

from ivsa.core.campaign import CampaignEnvironment, CampaignReport, CaseStatus, TrunkProfile
from ivsa.core.exceptions import ReportGenerationError

_STATUS_LABELS = {
    CaseStatus.OK: "OK",
    CaseStatus.NOK: "NOK",
    CaseStatus.NON_TESTE: "Non testé",
    CaseStatus.OBSERVATION: "Observation",
}


def _table(lines: list[str], header: tuple[str, ...], rows: list[tuple[str, ...]]) -> None:
    lines.append("| " + " | ".join(header) + " |")
    lines.append("|" + "|".join(" --- " for _ in header) + "|")
    for row in rows:
        lines.append("| " + " | ".join(str(cell) for cell in row) + " |")
    lines.append("")


def build_markdown_guide(
    environment: CampaignEnvironment,
    profile: TrunkProfile,
    *,
    topology: object | None = None,
    campaign: CampaignReport | None = None,
) -> str:
    """Construit le guide de configuration Markdown.

    `topology` est un `ivsa.core.topology.VoipTopology` optionnel (typé en
    `object` pour éviter un import circulaire au chargement du module).
    """

    env = environment
    keepalive = profile.options_keepalive
    now = datetime.now(timezone.utc).strftime("%d/%m/%Y")

    lines: list[str] = []
    push = lines.append

    push(f"# Guide de configuration — Téléphonie SIP\n")
    push(
        f"## Interconnexion {env.ipbx_vendor}"
        f"{f' {env.ipbx_version}' if env.ipbx_version else ''} — {env.trunk_type} {env.operator}"
    )
    push("")
    push(f"*{env.organization} — généré le {now}. Document de travail à adapter à chaque déploiement.*")
    push("")

    push("## 1. Introduction")
    push("")
    push("### 1.1 Objectif")
    push("")
    push(
        f"Ce guide assiste la configuration d'un environnement {env.ipbx_vendor}"
        f"{f' {env.ipbx_version}' if env.ipbx_version else ''} pour l'interconnexion à la "
        f"plateforme de l'opérateur {env.operator} via un {env.trunk_type}."
    )
    push("")
    push(
        "> **Attention** : ce guide décrit une interconnexion SIP non chiffrée entre "
        "l'opérateur et le client. Pour le chiffrement (TLS/SRTP), se rapprocher de "
        "l'opérateur afin d'obtenir la documentation adéquate."
    )
    push("")

    push("### 1.2 Environnement technique")
    push("")
    rows: list[tuple[str, ...]] = []
    nodes = list(getattr(topology, "nodes", []) or [])
    for node in nodes:
        fingerprint = getattr(node, "fingerprint", None)
        if fingerprint is None:
            identity, version = "Empreinte inconnue", ""
        else:
            identity = fingerprint.vendor + (f" {fingerprint.model}" if fingerprint.model else "")
            version = fingerprint.firmware or ""
        rows.append((getattr(node, "role").value, identity, version, getattr(node, "ip")))
    if rows:
        _table(lines, ("Rôle", "Équipement", "Version", "Adresse IP"), rows)
    else:
        _table(
            lines,
            ("Équipement", "Marque / Modèle", "Version"),
            [
                ("IPBX", f"{env.ipbx_vendor}", env.ipbx_version or "à compléter"),
                ("Firewall / Routeur", "à compléter", "à compléter"),
                ("Téléphones", "à compléter", "à compléter"),
                ("Passerelle VoIP / ATA", "à compléter", "à compléter"),
            ],
        )

    if campaign is not None:
        push("### 1.3 Fonctionnalités testées et validées")
        push("")
        _table(
            lines,
            ("Fonctionnalité", "Résultat"),
            [(category.name, _STATUS_LABELS[category.status]) for category in campaign.categories],
        )

    push("### 1.4 Prérequis")
    push("")
    push(f"- IPBX {env.ipbx_vendor}{f' en version {env.ipbx_version}' if env.ipbx_version else ''} licencié.")
    push("- Une synchronisation avec une source NTP sûre.")
    push("- La fonction **SIP ALG désactivée** sur le firewall/routeur d'accès.")
    push("")

    push("## 2. Caractéristiques du firewall / routeur")
    push("")
    push("Conventions utilisées ci-dessous :")
    push("")
    push("- `A.B.C.D` : adresse SIP (signalisation) du SBC opérateur ;")
    push("- `E.F.G.H` : adresse Media (RTP) du SBC opérateur ;")
    push("- `L.M.N.O` : adresse IP interne de l'IPBX ;")
    push("- `W.X.Y.Z` : adresse IP publique du client.")
    push("")
    push(
        "Se rapprocher de l'opérateur pour obtenir les adresses exactes du service. "
        "La matrice NAT attendue est la suivante :"
    )
    push("")
    push("**NAT — Port Forward**")
    push("")
    _table(
        lines,
        ("Protocole", "Adresse source", "Adresse destination", "NAT IP"),
        [
            (profile.transport, "A.B.C.D", "W.X.Y.Z", "L.M.N.O"),
            (profile.transport, "E.F.G.H", "W.X.Y.Z", "L.M.N.O"),
        ],
    )
    push("**NAT — Outbound**")
    push("")
    _table(
        lines,
        ("Protocole", "Adresse source", "Adresse destination", "NAT IP"),
        [
            (profile.transport, "L.M.N.O", "A.B.C.D", "W.X.Y.Z"),
            (profile.transport, "L.M.N.O", "E.F.G.H", "W.X.Y.Z"),
        ],
    )
    push("**Règles de filtrage WAN**")
    push("")
    _table(
        lines,
        ("Protocole", "Source", "Port source", "Destination", "Port destination"),
        [
            (f"IPv4 {profile.transport}", "A.B.C.D", "5060", "L.M.N.O", "5060"),
            (f"IPv4 {profile.transport}", "E.F.G.H", "plage RTP opérateur", "L.M.N.O", "plage RTP IPBX"),
        ],
    )

    push("## 3. Paramètres à fournir à l'intégrateur")
    push("")
    _table(
        lines,
        ("Paramètre", "Valeur"),
        [
            ("Adresse IP interne de l'IPBX", "à compléter"),
            ("Adresse IP publique du client", "à compléter"),
            ("Port SIP de l'IPBX", "5060"),
            ("Plage des ports RTP de l'IPBX", "à compléter"),
            ("Adresse IP du SBC opérateur (SIP)", "à compléter"),
            ("Adresse IP du SBC opérateur (Media)", "à compléter"),
            ("Port SIP du SBC opérateur", "5060"),
            ("Tranche SDA configurée sur le trunk", "à compléter"),
            ("NDI de chaque site", "à compléter"),
            ("Longueur des numéros appelés (appels entrants)", "à compléter"),
            ("Longueur des numéros appelants (appels sortants)", "à compléter"),
        ],
    )

    push("## 4. Paramètres à fournir à l'opérateur")
    push("")
    push(
        "Pour le raccordement au service, fournir à l'opérateur l'adresse IP "
        "(interne ou publique selon l'architecture) de l'IPBX."
    )
    push("")

    push("## 5. Configuration du trunk SIP")
    push("")
    _table(
        lines,
        ("Option", "Valeur attendue"),
        [
            ("Transport", profile.transport),
            (
                "Keep-Alive SIP OPTIONS",
                f"{'Activé' if keepalive.expected else 'Désactivé'} — période {keepalive.period_seconds:.0f}s",
            ),
            (
                "Enregistrement SIP",
                {"required": "Obligatoire", "disabled": "Désactivé"}.get(profile.registration, "Facultatif"),
            ),
            ("Codecs audio (ordre de priorité)", ", ".join(profile.codec_order) or "à compléter"),
            (
                "Mode DTMF",
                {"rfc4733": "Hors-bande (RFC 4733 / telephone-event)", "inband": "Inband", "both": "Hors-bande ou inband"}.get(
                    profile.dtmf_mode, profile.dtmf_mode
                ),
            ),
            (
                "Transport fax",
                {"g711a": "G.711A uniquement (T.38 interdit)", "t38": "T.38", "both": "T.38 ou G.711A"}.get(
                    profile.fax_transport, profile.fax_transport
                ),
            ),
            ("Méthodes SIP autorisées", ", ".join(profile.allowed_methods) or "à compléter"),
            ("En-têtes interdits", "Referred-By (et tout en-tête exposant l'adressage LAN privé)"),
        ],
    )

    push("### 5.1 Points d'attention")
    push("")
    push(
        "- **Appels d'urgence** : l'IPBX doit présenter le numéro de désignation "
        "d'installation (NDI) du site de l'utilisateur dans l'en-tête `P-Asserted-Identity` "
        f"(numéros surveillés : {', '.join(profile.emergency_numbers) or 'à définir'}). "
        "Le NDI doit être routé vers un poste joignable pour permettre le rappel par les secours."
    )
    push(
        "- **Appels masqués (CLIR)** : positionner `Privacy: id` (ou valeur équivalente acceptée) "
        "et conserver l'identité réelle dans `P-Asserted-Identity`."
    )
    push(
        "- **Contrôle d'admission (CAC)** : limiter le nombre d'appels simultanés du trunk et "
        "rejeter les appels excédentaires en « 503 Service Unavailable » "
        "(cause No Circuit/Channel Available)."
    )
    push(
        "- **Renvois et transferts** : les émettre sur le réseau opérateur au travers de "
        "RE-INVITE ; supprimer l'en-tête `Referred-By` s'il est généré par l'IPBX."
    )
    if profile.fax_transport == "g711a":
        push(
            "- **Fax** : configurer les équipements (passerelle VoIP/ATA, serveur de fax) en "
            "G.711A pass-through : désactiver T.38, la suppression de silence et "
            "l'annulation d'écho sur les ports fax."
        )
    push("")

    push("## 6. Vérification de l'interconnexion")
    push("")
    push(
        "Après configuration, capturer les flux SIP/RTP du trunk (`.pcapng`) puis exécuter la "
        "campagne de validation automatique :"
    )
    push("")
    push("```bash")
    push("python -m ivsa.campaign --pcap capture_trunk.pcapng \\")
    push(f"    --operator \"{env.operator}\" --ipbx-vendor \"{env.ipbx_vendor}\" \\")
    push("    --output-md rapport_interop.md --output-docx rapport_interop.docx")
    push("```")
    push("")

    return "\n".join(lines)


def write_markdown_guide(
    environment: CampaignEnvironment,
    profile: TrunkProfile,
    output_path: str | Path,
    *,
    topology: object | None = None,
    campaign: CampaignReport | None = None,
) -> Path:
    output_path = Path(output_path)
    try:
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(
            build_markdown_guide(environment, profile, topology=topology, campaign=campaign),
            encoding="utf-8",
        )
    except OSError as exc:
        raise ReportGenerationError(
            f"Impossible d'écrire le guide de configuration vers {output_path} : {exc}"
        ) from exc
    return output_path
