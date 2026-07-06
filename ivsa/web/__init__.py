"""Interface web locale IVSA — coordination des analyses de captures SIP.

Application FastAPI + SPA locale (sans dépendance CDN) inspirée des ateliers
d'analyse PCAP self-hosted : upload de captures, analyse asynchrone, vue
d'ensemble KPI, topologie, audit de conformité, campagne d'interopérabilité,
détection de dérive entre captures et rapport IA via un modèle Ollama local.

    python -m ivsa.web            # http://127.0.0.1:8100
"""
