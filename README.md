# IVSA — Interop Validation & Security Automator

Outil local d'audit, de validation d'interopérabilité et de cartographie de
Trunks SIP ToIP à partir de captures réseau `.pcapng`. Quatre chaînes de
traitement complémentaires, partageant le même moteur de parsing réseau
(`ivsa/core/parser.py`, Pyshark + Scapy) :

1. **Audit de conformité/sécurité** (`ivsa.cli`) — application d'un
   référentiel de règles métier compilé depuis une base de connaissances
   documentaire, et génération d'un rapport d'audit Microsoft Word (`.docx`).
2. **Campagne de tests d'interopérabilité** (`ivsa.campaign`) — exécution
   automatique du plan de tests générique compilé depuis les rapports de
   tests d'interopérabilité de référence (appel de base, renvoi/transfert,
   interaction features, fax, SIP OPTIONS, CAC, appel d'urgence,
   enregistrement), verdicts OK/NOK/NON TESTÉ/OBSERVATION avec preuves par
   trame, et génération du rapport d'interopérabilité (Markdown + Word) et
   d'un guide de configuration générique.
3. **Cartographie SIP + IA** (`ivsa.sip_parser` / `ivsa.diff_engine` /
   `ivsa.sip_analyzer_ai` / `ivsa.api`) — extraction JSON de la topologie
   IPBX/terminaux/Trunk et des KPI (INVITE/REGISTER, codes d'erreur, codecs),
   détection de dérive entre deux captures, et génération d'un rapport
   d'audit en langage naturel par un LLM Ollama local.
4. **Interface web locale** (`ivsa.web`) — SPA self-hosted (inspirée des
   ateliers d'analyse PCAP type TracePcap) qui coordonne l'ensemble : upload
   de captures, analyse asynchrone, vue d'ensemble KPI, topologie, audit de
   conformité, campagne d'interopérabilité, dérive entre captures et rapport
   IA Ollama.

> Les référentiels (`rules.yaml`, `test_plan.yaml`) et les livrables générés
> sont **entièrement génériques** : aucun opérateur, constructeur ou société
> n'y est codé en dur. Les identités (opérateur, IPBX, organisation...) et
> les spécificités contractuelles (codecs STAS, DTMF, transport fax...) sont
> injectées en paramètres au lancement.

## Prérequis

- **Python 3.11+**
- **TShark** (CLI Wireshark) installé et dans le `PATH` — requis par Pyshark
  pour toute la partie parsing SIP/SDP (`apt-get install tshark` /
  `brew install wireshark` / `winget install WiresharkFoundation.Wireshark`
  sous Windows).
- **Ollama** en local avec un modèle chargé (`ollama pull gemma2:2b`),
  requis uniquement pour `ivsa.sip_analyzer_ai` et l'endpoint `/report` de
  l'API — le reste de l'outil (parsing, règles, diff) fonctionne sans.

## Installation

```bash
python3 -m pip install -r requirements.txt
# Développement / tests :
python3 -m pip install -r requirements-dev.txt
```

Ou en installant le paquet lui-même, ce qui expose trois commandes console :

```bash
python3 -m pip install -e .
ivsa --help            # équivalent de python3 -m ivsa.cli
ivsa-campaign --help   # équivalent de python3 -m ivsa.campaign
ivsa-web               # équivalent de python3 -m ivsa.web
```

## Stack technique

| Besoin | Outil |
| --- | --- |
| Parsing SIP/SDP applicatif profond | `Pyshark` (moteur TShark) |
| Analyse de trames bas niveau (NAT, MAC, timing RTP) | `Scapy` |
| Validation stricte des schémas de données | `Pydantic v2` |
| Normalisation SIEM | JSON structuré → Elastic Common Schema (ECS) v8.x |
| Génération des rapports Word | `python-docx` + `docxtpl` (Jinja2 sur `.docx`) |
| API locale et interface web | `FastAPI` + `uvicorn` (SPA vanilla JS servie en statique) |
| Rapport d'audit en langage naturel | `Ollama` local (`gemma2:2b` par défaut) via `requests` |
| Plan de tests d'interopérabilité | `test_plan.yaml` générique (profil de trunk paramétrable) |

## Architecture du projet

```
ivsa/
├── cli.py                       # CLI : audit de conformité -> rapport Word
├── campaign.py                   # CLI : campagne d'interopérabilité -> rapports md/docx/json
├── sip_parser.py                # CLI : capture .pcapng -> JSON (topologie + KPI)
├── diff_engine.py                # CLI : deux JSON -> rapport de dérive
├── sip_analyzer_ai.py            # CLI : JSON -> rapport Markdown (agent IA Ollama)
├── api.py                        # API FastAPI stateless (/analyze, /diff, /report)
├── web/
│   ├── __main__.py               # Point d'entrée `python -m ivsa.web` (uvicorn, --host/--port/--workspace)
│   ├── app.py                    # Application web stateful (API FastAPI + workspace + jobs asynchrones)
│   ├── store.py                  # Espace de travail disque (captures, snapshots, audits, campagnes)
│   └── static/                   # SPA locale (HTML/CSS/JS, sans CDN)
├── config/
│   ├── rules.yaml                # Référentiel de règles de conformité et de sécurité
│   └── test_plan.yaml            # Plan de tests d'interopérabilité générique
├── core/
│   ├── models.py                 # Schémas Pydantic v2 (SIP, SDP, Anomalie, ECS...)
│   ├── sdp.py                    # Parseur SDP (RFC 4566) autonome
│   ├── parser.py                 # Moteur Pyshark + Scapy (extraction réseau, MAC)
│   ├── topology.py               # Fingerprint IPBX/terminaux, mapping du Trunk SIP
│   ├── kpi.py                    # Taux succès INVITE/REGISTER, codes d'erreur, codecs
│   ├── rules_engine.py           # Chargement rules.yaml + application des règles
│   ├── campaign.py               # Moteur de campagne (plan de tests -> verdicts + preuves)
│   ├── interop_reporter.py       # Rapport d'interopérabilité (Markdown + Word)
│   ├── guide_builder.py          # Guide de configuration générique (Markdown)
│   ├── ecs_formatter.py          # Normalisation SIEM (ECS v8.x, export NDJSON)
│   ├── reporter.py               # Génération du rapport Word d'audit (docxtpl)
│   └── exceptions.py             # Hiérarchie d'exceptions applicatives
├── scripts/
│   └── build_report_template.py  # Génère templates/audit_report_template.docx
└── templates/
    └── audit_report_template.docx  # Gabarit Word (charte + balises Jinja2)

tests/
├── conftest.py                   # Fixtures pytest (RulesConfig, captures synthétiques)
├── fixtures/
│   ├── pcap_builder.py           # Générateurs de captures .pcapng (Scapy)
│   └── snapshot_builder.py       # Générateurs d'AuditSnapshot synthétiques (sans tshark)
├── test_sdp.py / test_models.py / test_rules_engine.py / test_topology.py / test_kpi.py
├── test_parser.py / test_ecs_formatter.py / test_reporter.py / test_cli.py
├── test_sip_parser.py / test_diff_engine.py / test_sip_analyzer_ai.py / test_api.py
├── test_campaign.py              # Moteur de campagne + rapports interop + guide
└── test_web.py                   # Interface web (workspace, jobs, endpoints, livrables)
```

## Référentiel de règles (`ivsa/config/rules.yaml`)

| Règle | Source documentaire | Contrôle |
| --- | --- | --- |
| `NAT-001` | Guide OXO — matrice de flux NAT | Isolation des flux SIP/RTP vis-à-vis du SBC opérateur déclaré |
| `ID-002` | Rapport OXO / Asterisk §Interaction Features | Présence de `P-Asserted-Identity` + `Privacy` conforme sur appel masqué |
| `HDR-003` | Rapport Asterisk §Renvoi et transfert | En-têtes interdits (`Referred-By`) et fuite d'IP LAN (RFC 1918) |
| `MET-004` | Rapport OXO / Asterisk §Appel de base | Méthodes SIP hors whitelist STAS dans `Allow` |
| `COD-005` | Rapport OXO / Asterisk §Appel de base | Ordre de priorité codec STAS (G.729 avant G.711A) |
| `FAX-006` | Guide OXO §Paramétrage des fax | Négociation T.38 non supportée sur le Trunk OTT |
| `ENC-007` | Guide OXO (avertissement Trunk non chiffré) | Chiffrement TLS/OAuth2 des flux annexes (Fax2Mail/Mail2Fax) |
| `RFC-008` | RFC 3261 §17 / Rapport OXO §Appel de base | Réponses 480/486 hors machine d'état SIP |
| `RTP-009` | Rapport Asterisk §Comportement anormal des flux RTP | Persistance de flux RTP après clôture `BYE` |
| `SUP-010` | Rapport OXO / Asterisk §SIP OPTIONS | Périodicité de supervision `SIP OPTIONS` (60s) |

## Utilisation

### 1. Audit de conformité/sécurité (rapport Word)

```bash
python3 -m ivsa.cli \
    --pcap capture_trunk_operateur.pcapng \
    --client "Client Démo SA" --site "Siège Paris" \
    --ipbx-vendor Asterisk --ipbx-version 22.1.0 \
    --operator "Opérateur X" --trunk-type "OTT SIP" \
    --sbc-sip-ip 203.0.113.10 --sbc-rtp-ip 203.0.113.10 \
    --output rapport_audit.docx \
    --ecs-output anomalies.ndjson \
    --strict
```

Options principales :

- `--pcap` (obligatoire) : capture réseau `.pcapng` à analyser.
- `--rules` : référentiel YAML alternatif (défaut : `ivsa/config/rules.yaml`).
- `--template` : gabarit Word alternatif.
- `--output` : chemin du rapport Word généré.
- `--ecs-output` : export NDJSON des anomalies au format ECS (ingestion
  Logstash/ELK).
- `--sbc-sip-ip` / `--sbc-rtp-ip` : adresses IP du SBC opérateur (répétables),
  utilisées pour la vérification de la matrice de flux NAT et reportées dans
  l'en-tête du rapport.
- `--strict` : code de sortie `2` si au moins une non-conformité (`FAIL`) est
  détectée (utile en intégration continue).

Le rapport Word généré contient : les informations générales (client, site,
IPBX, opérateur, SBC déclaré, volumétrie de la capture), la synthèse des
résultats (compteurs PASS/FAIL/WARNING, répartition des anomalies par
sévérité, taux de succès des transactions INVITE/REGISTER), le détail de
chaque point de contrôle avec preuves par numéro de trame, risque cyber et
remédiation, et les références documentaires du référentiel. Les tableaux
sont protégés contre les coupures de ligne en saut de page (lignes
insécables, en-têtes répétés).

Le code de sortie est `0` en cas de succès, `1` en cas d'erreur applicative
(capture illisible, référentiel invalide, gabarit corrompu, ...), `2` en mode
`--strict` si des non-conformités ont été détectées.

### 2. Cartographie SIP + KPI (JSON)

```bash
python3 -m ivsa.sip_parser --pcap capture_trunk_operateur.pcapng --output analyse.json
```

Produit un JSON structuré (`AuditSnapshot`) avec trois sections :

- `metadata` : nom de la capture, nombre de paquets/messages/dialogues.
- `topology` : équipements identifiés (`nodes`, avec rôle IPBX / Terminal SIP
  / SBC opérateur, empreinte vendeur/modèle/firmware déduite du header
  `User-Agent`/`Server`, adresse MAC) et liens de Trunk SIP (`trunks`, avec
  IP/port/transport).
- `kpi` : taux de succès `invite`/`registration`, volumétrie des
  `error_codes` (401, 403, 503, ...), et `codecs` négociés dans les corps SDP.

### 3. Détection de dérive entre deux captures

```bash
python3 -m ivsa.diff_engine --baseline analyse_j1.json --current analyse_j2.json
```

Compare deux JSON produits par `sip_parser` et signale : nouveaux
équipements, équipements disparus, changement d'IP ou de MAC d'un équipement
déjà connu (ex : passerelle IPBX), changement de firmware/`User-Agent`, ajout
ou retrait d'un pair de Trunk SIP opérateur, et dérive des KPI (taux de
succès, nouveaux codes d'erreur). Code de sortie `2` si une dérive est
détectée, `0` sinon.

### 4. Rapport d'audit IA (Ollama local)

```bash
python3 -m ivsa.sip_analyzer_ai --snapshot analyse.json --output audit_report.md
```

Envoie le JSON (réduit en digests factuels compacts, pas le JSON brut) à un
modèle Ollama local (`gemma2:2b` par défaut sur `http://localhost:11434`) en
trois appels ciblés, et génère un rapport Markdown avec trois sections :
Synthèse de l'Infrastructure, Analyse de Performance & Conformité du Trunk,
Recommandations Techniques. Options : `--model`, `--ollama-url`.

> Un modèle 2B reste sujet à des imprécisions factuelles occasionnelles (ex :
> confondre un codec standard avec une variante non conforme) — le rapport
> généré nécessite une relecture humaine, il n'est pas destiné à être diffusé
> tel quel.

### 5. API locale

```bash
uvicorn ivsa.api:app --reload --host 127.0.0.1 --port 8000
```

Trois endpoints, en miroir des CLI ci-dessus, **API stateless** (le client
renvoie lui-même le JSON obtenu d'un appel précédent pour `/diff`/`/report`) :

```bash
# Upload d'un pcap -> AuditSnapshot JSON
curl -X POST http://127.0.0.1:8000/analyze -F "pcap=@capture.pcapng"

# Deux AuditSnapshot -> rapport de dérive JSON
curl -X POST http://127.0.0.1:8000/diff \
    -H "Content-Type: application/json" \
    -d '{"baseline": <snapshot_json>, "current": <snapshot_json>}'

# Un AuditSnapshot -> rapport Markdown (via Ollama, ~60-90s)
curl -X POST http://127.0.0.1:8000/report \
    -H "Content-Type: application/json" \
    -d '{"snapshot": <snapshot_json>}' --max-time 150
```

Documentation interactive auto-générée sur `http://127.0.0.1:8000/docs`. Les
erreurs applicatives (`PcapParsingError`, `OllamaError`, ...) sont retournées
en JSON avec un code HTTP adapté (400/502/504), jamais en traceback brut.

### 6. Campagne de tests d'interopérabilité

```bash
python3 -m ivsa.campaign \
    --pcap appel_de_base.pcapng --pcap renvoi_transfert.pcapng \
    --organization "Organisation" --operator "Opérateur X" \
    --ipbx-vendor "IPBX Y" --ipbx-version 1.0 --trunk-type "Trunk SIP OTT" \
    --codec-order G729,PCMA --dtmf-mode rfc4733 --fax-transport g711a \
    --output-md rapport_interop.md --output-docx rapport_interop.docx \
    --output-json campagne.json --guide-md guide_configuration.md \
    --strict
```

Exécute le plan de tests générique (`ivsa/config/test_plan.yaml`) sur une ou
plusieurs captures agrégées. Chaque cas de test reçoit un verdict :

- **OK** : le comportement attendu est observé ;
- **NOK** : un écart est observé (preuves par numéros de trame) ;
- **NON TESTÉ** : le scénario n'est pas observable dans la capture ;
- **OBSERVATION** : constat factuel à valider par l'analyste.

Le verdict global suit la logique des rapports de référence : **VALIDE**,
**VALIDE AVEC RÉSERVES** (écarts non bloquants uniquement, ex : en-tête
`Referred-By` présent mais sans impact), **NON VALIDE** (au moins un écart
bloquant, ex : appel d'urgence sans `P-Asserted-Identity`), ou
**NON ÉVALUABLE**. En mode `--strict`, le code de sortie est `2` si NON
VALIDE et `3` si VALIDE AVEC RÉSERVES (exploitable en CI).

Les rapports générés (Markdown/Word) suivent la structure canonique des
rapports de tests d'interopérabilité : environnement de test,
caractéristiques du trunk, résultats par catégorie (Scénario / Problèmes
rencontrés / Analyse et recommandation), conclusion et références RFC. Le
profil de trunk est surchargeable sans toucher au code : `--plan` (plan de
tests YAML alternatif), `--codec-order`, `--dtmf-mode` (rfc4733/inband/both),
`--fax-transport` (g711a/t38/both), `--options-period`, `--registration`
(required/optional/disabled) et `--emergency-numbers`.

### 7. Interface web locale

```bash
python3 -m ivsa.web            # http://127.0.0.1:8100
# ou : ivsa-web / uvicorn ivsa.web.app:app --port 8100
```

Options de lancement (`python3 -m ivsa.web` / `ivsa-web`) :

- `--host` : adresse d'écoute (défaut `127.0.0.1`, l'outil reste local).
- `--port` : port d'écoute (défaut `8100`).
- `--workspace` : espace de travail disque (défaut `~/.ivsa/workspace`,
  surchargeable par la variable d'environnement `$IVSA_WORKSPACE`).

Interface **self-hosted** (aucune dépendance CDN, aucune donnée ne quitte la
machine) qui coordonne toutes les chaînes de traitement des sections
précédentes derrière une SPA vanilla JS et une API FastAPI locale. À la
différence de l'API stateless (§5), l'application web est **stateful** :
chaque capture uploadée est persistée dans le workspace et ré-exploitable
d'un onglet à l'autre sans ré-uploader ni recopier les JSON intermédiaires.

Contrairement aux CLI, TShark n'est requis qu'au moment de l'analyse d'une
capture ; l'application démarre et sert la SPA même si TShark est absent
(l'indicateur de santé le signale et l'analyse échouera avec un statut
`error`).

#### Onglets de la SPA

| Onglet | Contenu |
| --- | --- |
| Captures | Upload drag & drop `.pcap`/`.pcapng`/`.cap` (multi-fichiers), analyse asynchrone en arrière-plan, tableau des statuts (`Analyse…` → `Analysée` / `Erreur`) |
| Vue d'ensemble | Tuiles KPI, taux de succès INVITE/REGISTER, codes d'erreur, codecs négociés de la capture sélectionnée |
| Topologie | Cartographie SVG interactive (terminaux / IPBX / SBC opérateur, liens de trunk, MAC, empreintes vendeur/modèle/firmware) |
| Conformité | Audit `rules.yaml` (matrice NAT, en-têtes interdits, RFC 3261...) avec anomalies détaillées, saisie du contexte de rapport (client, site, IPBX, opérateur, IP SBC SIP/RTP...), export du rapport Word (`.docx`) et export SIEM (`.ndjson` ECS) |
| Campagne | Plan de tests d'interopérabilité, environnement et surcharges du profil de trunk (codecs, DTMF, fax, période OPTIONS, enregistrement), verdict global, preuves par trame, export `.md`/`.docx` et guide de configuration |
| Dérive | Comparaison de deux captures déjà analysées (équipements, IP/MAC/firmware, trunks, KPI) |
| Rapport IA | Rapport en langage naturel via un modèle Ollama local (modèle et URL paramétrables), export `.md` |

#### Espace de travail disque

Les captures et tous leurs artefacts d'analyse sont conservés sous le
workspace, une capture par répertoire (identifiant court généré à l'upload) :

```
<workspace>/captures/<id>/
├── capture.pcapng   # la capture originale
├── meta.json        # métadonnées + statut du job d'analyse (processing/done/error)
├── snapshot.json    # AuditSnapshot produit par ivsa.sip_parser
├── audit.json       # dernier audit de conformité (optionnel)
└── campaign.json    # dernier résultat de campagne (optionnel)
```

L'analyse d'une capture uploadée est lancée dans un thread d'arrière-plan
(pool de 2 workers) ; le front interroge le statut par polling
(`processing` → `done` / `error`), à la manière des plateformes d'analyse
PCAP self-hosted. Le workspace étant sur disque, les captures et analyses
survivent au redémarrage du serveur.

#### API REST locale

La SPA n'est qu'un client de l'API FastAPI montée sur le même serveur.
Chaque endpoint est directement utilisable (scripts, `curl`) et documenté de
façon interactive sur `http://127.0.0.1:8100/docs`.

| Méthode & endpoint | Rôle |
| --- | --- |
| `GET /api/health` | État : version, disponibilité TShark/Ollama, chemin du workspace, nombre de captures |
| `GET /api/plan` | Plan de tests d'interopérabilité générique (`test_plan.yaml`) |
| `POST /api/captures` | Upload d'une capture (`202`, lance l'analyse en arrière-plan) |
| `GET /api/captures` | Liste des captures et de leur statut |
| `GET /api/captures/{id}` | Métadonnées + `AuditSnapshot` d'une capture |
| `DELETE /api/captures/{id}` | Supprime une capture et ses artefacts |
| `POST /api/captures/{id}/audit` | Exécute l'audit de conformité (contexte + IP SBC) |
| `GET /api/captures/{id}/audit` | Dernier audit stocké |
| `GET /api/captures/{id}/audit/report.docx` | Rapport Word d'audit |
| `GET /api/captures/{id}/audit/anomalies.ndjson` | Export SIEM ECS des anomalies |
| `POST /api/captures/{id}/campaign` | Exécute la campagne d'interopérabilité (environnement + profil) |
| `GET /api/captures/{id}/campaign` | Dernier résultat de campagne |
| `GET /api/captures/{id}/campaign/report.md` | Rapport d'interopérabilité Markdown |
| `GET /api/captures/{id}/campaign/report.docx` | Rapport d'interopérabilité Word |
| `POST /api/captures/{id}/guide` | Guide de configuration générique (Markdown) |
| `POST /api/diff` | Dérive entre deux captures analysées (`baseline_id`, `current_id`) |
| `POST /api/captures/{id}/ai-report` | Rapport d'audit IA via Ollama local |

L'indicateur de santé en en-tête de la SPA (issu de `/api/health`) signale la
disponibilité de TShark et d'Ollama. Comme pour l'API stateless, les erreurs
applicatives (`PcapParsingError`, `OllamaError`, ...) sont retournées en JSON
avec un code HTTP adapté (400/502/504), jamais en traceback brut.

## Feuille de route — coordination par IA locale

L'intégration Ollama actuelle (`sip_analyzer_ai`, onglet « Rapport IA »)
génère la synthèse en langage naturel. L'étape suivante consistera à faire
de l'IA locale le **coordinateur** des analyses : choix des contrôles à
approfondir selon les premiers constats, corrélation
audit/campagne/dérive, et rédaction assistée des sections « Analyse et
recommandation » des rapports d'interopérabilité — toujours en local, sans
sortie de données.

## Régénérer le gabarit de rapport

Le gabarit Word (`ivsa/templates/audit_report_template.docx`) est un artefact
binaire versionné, généré par :

```bash
python3 -m ivsa.scripts.build_report_template
```

## Tests

```bash
python3 -m pytest
```

La suite de tests génère ses propres captures `.pcapng` synthétiques (via
Scapy) reproduisant fidèlement les écarts documentés dans les rapports de
tests d'interopérabilité de référence, ainsi que des `AuditSnapshot`
synthétiques (sans dépendance TShark) pour tester `diff_engine`/`api` de
façon rapide et déterministe. Toutes les adresses utilisées dans les
fixtures appartiennent aux plages documentaires RFC 1918/RFC 5737. Les tests
qui invoquent réellement TShark sont automatiquement ignorés si le binaire
n'est pas disponible sur la machine d'exécution ; les tests de l'endpoint
`/report` mockent l'appel HTTP à Ollama (pas de dépendance à un serveur
Ollama réel en CI). Les tests de la campagne (`test_campaign.py`) rejouent
sur messages synthétiques les écarts documentés dans les rapports
d'interopérabilité de référence ; ceux de l'interface web (`test_web.py`)
mockent l'analyse pour valider la coordination (workspace, jobs
asynchrones, livrables) sans TShark.
