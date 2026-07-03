# IVSA — Interop Validation & Security Automator

Outil local d'audit et de cartographie de Trunks SIP ToIP à partir d'une
capture réseau `.pcapng`. Deux chaînes de traitement complémentaires,
partageant le même moteur de parsing réseau (`ivsa/core/parser.py`,
Pyshark + Scapy) :

1. **Audit de conformité/sécurité** (`ivsa.cli`) — application d'un
   référentiel de règles métier compilé depuis une base de connaissances
   documentaire, et génération d'un rapport d'audit Microsoft Word (`.docx`).
2. **Cartographie SIP + IA** (`ivsa.sip_parser` / `ivsa.diff_engine` /
   `ivsa.sip_analyzer_ai` / `ivsa.api`) — extraction JSON de la topologie
   IPBX/terminaux/Trunk et des KPI (INVITE/REGISTER, codes d'erreur, codecs),
   détection de dérive entre deux captures, et génération d'un rapport
   d'audit en langage naturel par un LLM Ollama local.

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

## Stack technique

| Besoin | Outil |
| --- | --- |
| Parsing SIP/SDP applicatif profond | `Pyshark` (moteur TShark) |
| Analyse de trames bas niveau (NAT, MAC, timing RTP) | `Scapy` |
| Validation stricte des schémas de données | `Pydantic v2` |
| Normalisation SIEM | JSON structuré → Elastic Common Schema (ECS) v8.x |
| Génération du rapport Word | `python-docx` + `docxtpl` (Jinja2 sur `.docx`) |
| API locale | `FastAPI` + `uvicorn` |
| Rapport d'audit en langage naturel | `Ollama` local (`gemma2:2b` par défaut) via `requests` |

## Architecture du projet

```
ivsa/
├── cli.py                       # CLI : audit de conformité -> rapport Word
├── sip_parser.py                # CLI : capture .pcapng -> JSON (topologie + KPI)
├── diff_engine.py                # CLI : deux JSON -> rapport de dérive
├── sip_analyzer_ai.py            # CLI : JSON -> rapport Markdown (agent IA Ollama)
├── api.py                        # API FastAPI locale (/analyze, /diff, /report)
├── config/
│   └── rules.yaml                # Référentiel de règles de conformité et de sécurité
├── core/
│   ├── models.py                 # Schémas Pydantic v2 (SIP, SDP, Anomalie, ECS...)
│   ├── sdp.py                    # Parseur SDP (RFC 4566) autonome
│   ├── parser.py                 # Moteur Pyshark + Scapy (extraction réseau, MAC)
│   ├── topology.py               # Fingerprint IPBX/terminaux, mapping du Trunk SIP
│   ├── kpi.py                    # Taux succès INVITE/REGISTER, codes d'erreur, codecs
│   ├── rules_engine.py           # Chargement rules.yaml + application des règles
│   ├── ecs_formatter.py          # Normalisation SIEM (ECS v8.x, export NDJSON)
│   ├── reporter.py               # Génération du rapport Word (docxtpl)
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
  utilisées pour la vérification de la matrice de flux NAT.
- `--strict` : code de sortie `2` si au moins une non-conformité (`FAIL`) est
  détectée (utile en intégration continue).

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
Ollama réel en CI).
