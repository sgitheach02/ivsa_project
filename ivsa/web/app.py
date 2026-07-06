"""Application web IVSA — coordination des analyses de Trunks SIP.

Enveloppe stateful au-dessus des moteurs existants (`sip_parser`,
`rules_engine`, `campaign`, `diff_engine`, `sip_analyzer_ai`) : les captures
uploadées sont conservées dans un espace de travail disque (`web.store`),
analysées en arrière-plan, puis exploitables depuis la SPA locale servie à la
racine (vue d'ensemble, topologie, conformité, campagne d'interopérabilité,
dérive, rapport IA Ollama).

Lancement :

    python -m ivsa.web                # http://127.0.0.1:8100
    uvicorn ivsa.web.app:app --port 8100
"""

from __future__ import annotations

import json
import logging
import shutil
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

import requests
from fastapi import FastAPI, File, HTTPException, Request, UploadFile
from fastapi.responses import FileResponse, JSONResponse, PlainTextResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from ivsa.core.campaign import (
    CampaignEnvironment,
    CampaignReport,
    TestPlan,
    run_campaign,
)
from ivsa.core.ecs_formatter import export_ndjson
from ivsa.core.exceptions import ConfigError, IvsaError, OllamaError, PcapParsingError, SnapshotError
from ivsa.core.guide_builder import build_markdown_guide
from ivsa.core.interop_reporter import build_docx_report, build_markdown_report
from ivsa.core.kpi import KpiReport, build_kpi_report
from ivsa.core.models import AnalysisMetadata, AnalysisResult, NetworkEndpoint
from ivsa.core.reporter import ReportBuilder
from ivsa.web.store import CaptureStore

logger = logging.getLogger("ivsa.web")

_STATIC_DIR = Path(__file__).resolve().parent / "static"
_DEFAULT_OLLAMA_BASE = "http://localhost:11434"


# -----------------------------------------------------------------------------
# Schémas des requêtes
# -----------------------------------------------------------------------------


class EnvironmentPayload(BaseModel):
    organization: str = "Organisation"
    tester: str = "IVSA"
    operator: str = "Opérateur"
    trunk_type: str = "Trunk SIP"
    ipbx_vendor: str = "IPBX"
    ipbx_version: str | None = None
    site: str | None = None


class CampaignRequest(BaseModel):
    environment: EnvironmentPayload = Field(default_factory=EnvironmentPayload)
    profile_overrides: dict[str, Any] = Field(default_factory=dict)


class AuditRequest(BaseModel):
    sbc_sip_ips: list[str] = Field(default_factory=list)
    sbc_rtp_ips: list[str] = Field(default_factory=list)
    # Contexte injecté dans l'en-tête du rapport Word.
    client_name: str | None = None
    site_name: str | None = None
    ipbx_vendor: str | None = None
    ipbx_version: str | None = None
    operator: str | None = None
    trunk_type: str | None = None
    analyst: str = "IVSA"


class DiffRequest(BaseModel):
    baseline_id: str
    current_id: str


class AiReportRequest(BaseModel):
    model: str | None = None
    ollama_url: str | None = None


# -----------------------------------------------------------------------------
# Analyse d'une capture (exécutée en arrière-plan et par les endpoints d'audit)
# -----------------------------------------------------------------------------


def _analyze_snapshot(pcap_path: Path):
    """Produit l'AuditSnapshot d'une capture (isolé pour être monkeypatchable en test)."""

    from ivsa.sip_parser import analyze_pcap

    return analyze_pcap(pcap_path)


def _extract_structures(pcap_path: Path) -> dict[str, Any]:
    """Extrait les structures détaillées nécessaires à l'audit et à la campagne."""

    from ivsa.core.parser import PcapAnalyzer

    analyzer = PcapAnalyzer(pcap_path)
    messages = analyzer.extract_sip_messages()
    dialogs = analyzer.build_dialogs(messages)
    return {
        "messages": messages,
        "dialogs": dialogs,
        "flows": analyzer.extract_network_flows(messages),
        "keepalives": analyzer.extract_keepalives(messages),
        "rtp_teardown_samples": analyzer.extract_rtp_teardown_samples(dialogs),
        "ancillary_observations": analyzer.detect_ancillary_observations(messages),
        "total_frames": analyzer.total_frame_count(),
    }


def _analysis_job(store: CaptureStore, capture_id: str) -> None:
    meta = store.read_meta(capture_id)
    if meta is None:
        return
    try:
        snapshot = _analyze_snapshot(store.pcap_path(capture_id))
        store.write_snapshot(capture_id, snapshot.model_dump_json(indent=2))
        kpi = snapshot.kpi
        store.update_meta(
            capture_id,
            status="done",
            error=None,
            summary={
                "total_packets": snapshot.metadata.total_packets_captured,
                "sip_messages": snapshot.metadata.total_sip_messages,
                "sip_dialogs": snapshot.metadata.total_sip_dialogs,
                "nodes": len(snapshot.topology.nodes),
                "trunks": len(snapshot.topology.trunks),
                "invite_success_rate": kpi.invite.success_rate_percent,
                "register_success_rate": kpi.registration.success_rate_percent,
                "error_codes": [entry.status_code for entry in kpi.error_codes],
            },
        )
        logger.info("Analyse terminée pour la capture %s.", capture_id)
    except Exception as exc:  # noqa: BLE001 - le job doit toujours consigner l'échec
        logger.exception("Échec de l'analyse de la capture %s", capture_id)
        store.update_meta(capture_id, status="error", error=str(exc))


# -----------------------------------------------------------------------------
# Application
# -----------------------------------------------------------------------------


def create_app(workspace: str | Path | None = None) -> FastAPI:
    app = FastAPI(
        title="IVSA Web",
        description="Interface web locale d'audit et de validation de Trunks SIP ToIP.",
        version="1.0.0",
    )
    store = CaptureStore(workspace)
    app.state.store = store
    app.state.executor = ThreadPoolExecutor(max_workers=2, thread_name_prefix="ivsa-analyze")

    # ----------------------------------------------------------------- Santé
    @app.get("/api/health")
    def health() -> dict[str, Any]:
        ollama_available = False
        try:
            response = requests.get(f"{_DEFAULT_OLLAMA_BASE}/api/tags", timeout=1.5)
            ollama_available = response.ok
        except requests.RequestException:
            ollama_available = False
        return {
            "version": app.version,
            "tshark_available": shutil.which("tshark") is not None,
            "ollama_available": ollama_available,
            "workspace": str(store.workspace),
            "captures": len(store.list_captures()),
        }

    # ------------------------------------------------------------ Plan de tests
    @app.get("/api/plan")
    def get_plan() -> dict[str, Any]:
        plan = TestPlan.from_yaml()
        return plan.model_dump(mode="json")

    # --------------------------------------------------------------- Captures
    @app.post("/api/captures", status_code=202)
    def upload_capture(pcap: UploadFile = File(...)) -> dict[str, Any]:
        filename = pcap.filename or "capture.pcapng"
        if not filename.lower().endswith((".pcap", ".pcapng", ".cap")):
            raise HTTPException(
                status_code=400,
                detail="Format non supporté : fournir une capture .pcap, .pcapng ou .cap.",
            )
        content = pcap.file.read()
        if not content:
            raise HTTPException(status_code=400, detail="Capture vide.")
        meta = store.create_capture(filename, content)
        app.state.executor.submit(_analysis_job, store, meta["id"])
        logger.info("Capture %s (%s) uploadée, analyse lancée.", meta["id"], filename)
        return meta

    @app.get("/api/captures")
    def list_captures() -> list[dict[str, Any]]:
        return store.list_captures()

    @app.get("/api/captures/{capture_id}")
    def get_capture(capture_id: str) -> dict[str, Any]:
        meta = store.read_meta(capture_id)
        if meta is None:
            raise HTTPException(status_code=404, detail="Capture inconnue.")
        return {"meta": meta, "snapshot": store.read_snapshot(capture_id)}

    @app.delete("/api/captures/{capture_id}")
    def delete_capture(capture_id: str) -> dict[str, Any]:
        if not store.delete_capture(capture_id):
            raise HTTPException(status_code=404, detail="Capture inconnue.")
        return {"deleted": capture_id}

    # ------------------------------------------------------------- Conformité
    def _rules_config():
        from ivsa.core.rules_engine import RulesConfig

        return RulesConfig.from_yaml(
            Path(__file__).resolve().parent.parent / "config" / "rules.yaml"
        )

    @app.post("/api/captures/{capture_id}/audit")
    def run_audit(capture_id: str, payload: AuditRequest) -> dict[str, Any]:
        from ivsa.core.rules_engine import RuleEngine

        meta = _require_capture(capture_id)
        structures = _extract_structures(store.pcap_path(capture_id))
        rules_config = _rules_config()
        engine = RuleEngine(rules_config)
        checks = engine.run_all(
            dialogs=structures["dialogs"],
            messages=structures["messages"],
            flows=structures["flows"],
            sbc_sip_endpoints=[NetworkEndpoint(ip=ip, port=5060) for ip in payload.sbc_sip_ips] or None,
            sbc_rtp_endpoints=[NetworkEndpoint(ip=ip, port=0) for ip in payload.sbc_rtp_ips] or None,
            rtp_teardown_samples=structures["rtp_teardown_samples"],
            keepalives=structures["keepalives"],
            ancillary_observations=structures["ancillary_observations"],
        )
        result = AnalysisResult(
            metadata=AnalysisMetadata(
                pcap_filename=meta["filename"],
                analyst=payload.analyst,
                client_name=payload.client_name,
                site_name=payload.site_name,
                ipbx_vendor=payload.ipbx_vendor,
                ipbx_version=payload.ipbx_version,
                operator=payload.operator,
                trunk_type=payload.trunk_type,
                sbc_sip_endpoint=", ".join(payload.sbc_sip_ips) or None,
                sbc_rtp_endpoint=", ".join(payload.sbc_rtp_ips) or None,
                total_packets_captured=structures["total_frames"],
                total_sip_messages=len(structures["messages"]),
                total_sip_dialogs=len(structures["dialogs"]),
                ruleset_name=rules_config.metadata.ruleset_name,
                ruleset_version=rules_config.metadata.ruleset_version,
            ),
            checks=checks,
        )
        kpi = build_kpi_report(structures["dialogs"], structures["messages"])

        payload_out = result.model_dump(mode="json")
        payload_out["pass_count"] = result.pass_count
        payload_out["fail_count"] = result.fail_count
        payload_out["warning_count"] = result.warning_count
        payload_out["severity_breakdown"] = result.severity_breakdown()
        payload_out["kpi"] = kpi.model_dump(mode="json")
        payload_out["ruleset_sources"] = rules_config.metadata.sources
        store.write_audit(capture_id, json.dumps(payload_out, ensure_ascii=False, indent=2))
        return payload_out

    @app.get("/api/captures/{capture_id}/audit")
    def get_capture_audit(capture_id: str) -> dict[str, Any]:
        _require_capture(capture_id)
        audit = store.read_audit(capture_id)
        if audit is None:
            raise HTTPException(status_code=404, detail="Aucun audit exécuté pour cette capture.")
        return audit

    @app.get("/api/captures/{capture_id}/audit/report.docx")
    def download_audit_docx(capture_id: str) -> FileResponse:
        stored = _require_audit(capture_id)
        result = AnalysisResult.model_validate(stored)
        kpi = KpiReport.model_validate(stored["kpi"]) if stored.get("kpi") else None
        output_path = store.capture_dir(capture_id) / "rapport_audit.docx"
        ReportBuilder().render(
            result, output_path, ruleset_sources=stored.get("ruleset_sources") or [], kpi=kpi
        )
        return FileResponse(
            output_path,
            media_type="application/vnd.openxmlformats-officedocument.wordprocessingml.document",
            filename="rapport_audit.docx",
        )

    @app.get("/api/captures/{capture_id}/audit/anomalies.ndjson")
    def download_audit_ecs(capture_id: str) -> FileResponse:
        stored = _require_audit(capture_id)
        result = AnalysisResult.model_validate(stored)
        output_path = store.capture_dir(capture_id) / "anomalies.ndjson"
        export_ndjson(result, _rules_config().siem_ecs, output_path)
        return FileResponse(
            output_path,
            media_type="application/x-ndjson",
            filename="anomalies.ndjson",
        )

    # --------------------------------------------------------------- Campagne
    @app.post("/api/captures/{capture_id}/campaign")
    def run_capture_campaign(capture_id: str, payload: CampaignRequest) -> dict[str, Any]:
        meta = _require_capture(capture_id)
        structures = _extract_structures(store.pcap_path(capture_id))
        report = run_campaign(
            messages=structures["messages"],
            dialogs=structures["dialogs"],
            keepalives=structures["keepalives"],
            profile_overrides=payload.profile_overrides,
            environment=CampaignEnvironment(**payload.environment.model_dump()),
            pcap_filenames=[meta["filename"]],
        )
        enriched = _enrich_campaign(report)
        store.write_campaign(capture_id, json.dumps(enriched, ensure_ascii=False, indent=2))
        return enriched

    @app.get("/api/captures/{capture_id}/campaign")
    def get_capture_campaign(capture_id: str) -> dict[str, Any]:
        _require_capture(capture_id)
        campaign = store.read_campaign(capture_id)
        if campaign is None:
            raise HTTPException(status_code=404, detail="Aucune campagne exécutée pour cette capture.")
        return campaign

    @app.get("/api/captures/{capture_id}/campaign/report.md")
    def download_campaign_markdown(capture_id: str) -> PlainTextResponse:
        report = _require_campaign(capture_id)
        return PlainTextResponse(
            build_markdown_report(report),
            media_type="text/markdown; charset=utf-8",
            headers={"Content-Disposition": 'attachment; filename="rapport_interop.md"'},
        )

    @app.get("/api/captures/{capture_id}/campaign/report.docx")
    def download_campaign_docx(capture_id: str) -> FileResponse:
        report = _require_campaign(capture_id)
        output_path = store.capture_dir(capture_id) / "rapport_interop.docx"
        build_docx_report(report, output_path)
        return FileResponse(
            output_path,
            media_type="application/vnd.openxmlformats-officedocument.wordprocessingml.document",
            filename="rapport_interop.docx",
        )

    # -------------------------------------------------------- Guide de config
    @app.post("/api/captures/{capture_id}/guide")
    def build_guide(capture_id: str, payload: CampaignRequest) -> dict[str, Any]:
        from ivsa.core.topology import VoipTopology

        _require_capture(capture_id)
        snapshot = store.read_snapshot(capture_id)
        topology = None
        if snapshot and snapshot.get("topology"):
            topology = VoipTopology.model_validate(snapshot["topology"])
        campaign_data = store.read_campaign(capture_id)
        campaign = CampaignReport.model_validate(campaign_data) if campaign_data else None
        plan = TestPlan.from_yaml().with_profile_overrides(payload.profile_overrides)
        markdown = build_markdown_guide(
            CampaignEnvironment(**payload.environment.model_dump()),
            plan.trunk_profile,
            topology=topology,
            campaign=campaign,
        )
        return {"markdown": markdown}

    # ----------------------------------------------------------------- Dérive
    @app.post("/api/diff")
    def diff(payload: DiffRequest) -> dict[str, Any]:
        from ivsa.diff_engine import diff_snapshots
        from ivsa.sip_parser import AuditSnapshot

        snapshots: list[AuditSnapshot] = []
        for capture_id in (payload.baseline_id, payload.current_id):
            _require_capture(capture_id)
            raw = store.read_snapshot(capture_id)
            if raw is None:
                raise HTTPException(
                    status_code=409,
                    detail=f"L'analyse de la capture {capture_id} n'est pas terminée.",
                )
            snapshots.append(AuditSnapshot.model_validate(raw))
        report = diff_snapshots(snapshots[0], snapshots[1])
        payload_out = report.model_dump(mode="json")
        payload_out["has_drift"] = report.has_drift
        return payload_out

    # -------------------------------------------------------------- Rapport IA
    @app.post("/api/captures/{capture_id}/ai-report")
    def ai_report(capture_id: str, payload: AiReportRequest) -> dict[str, Any]:
        from ivsa.sip_analyzer_ai import build_audit_report

        _require_capture(capture_id)
        snapshot = store.read_snapshot(capture_id)
        if snapshot is None:
            raise HTTPException(
                status_code=409, detail="L'analyse de la capture n'est pas terminée."
            )
        kwargs: dict[str, Any] = {}
        if payload.model:
            kwargs["model"] = payload.model
        if payload.ollama_url:
            kwargs["base_url"] = payload.ollama_url
        markdown = build_audit_report(snapshot, **kwargs)
        (store.capture_dir(capture_id) / "ai_report.md").write_text(markdown, encoding="utf-8")
        return {"markdown": markdown}

    # ------------------------------------------------------------ Utilitaires
    def _require_capture(capture_id: str) -> dict[str, Any]:
        meta = store.read_meta(capture_id)
        if meta is None:
            raise HTTPException(status_code=404, detail="Capture inconnue.")
        return meta

    def _require_campaign(capture_id: str) -> CampaignReport:
        _require_capture(capture_id)
        campaign_data = store.read_campaign(capture_id)
        if campaign_data is None:
            raise HTTPException(
                status_code=404, detail="Aucune campagne exécutée pour cette capture."
            )
        return CampaignReport.model_validate(campaign_data)

    def _require_audit(capture_id: str) -> dict[str, Any]:
        _require_capture(capture_id)
        audit_data = store.read_audit(capture_id)
        if audit_data is None:
            raise HTTPException(
                status_code=404, detail="Aucun audit exécuté pour cette capture."
            )
        return audit_data

    # ----------------------------------------------------- Gestion des erreurs
    @app.exception_handler(IvsaError)
    def handle_ivsa_error(request: Request, exc: IvsaError) -> JSONResponse:
        status_code = 500
        if isinstance(exc, (PcapParsingError, SnapshotError, ConfigError)):
            status_code = 400
        elif isinstance(exc, OllamaError):
            status_code = 504 if "délai" in str(exc).lower() else 502
        logger.error("%s %s -> %d : %s", request.method, request.url.path, status_code, exc)
        return JSONResponse(
            status_code=status_code,
            content={"error": type(exc).__name__, "message": str(exc)},
        )

    # -------------------------------------------------------------------- SPA
    app.mount("/static", StaticFiles(directory=_STATIC_DIR), name="static")

    @app.get("/", include_in_schema=False)
    def index() -> FileResponse:
        return FileResponse(_STATIC_DIR / "index.html")

    return app


def _enrich_campaign(report: CampaignReport) -> dict[str, Any]:
    """Sérialise un CampaignReport en y matérialisant les propriétés calculées."""

    payload = report.model_dump(mode="json")
    payload["verdict"] = report.verdict.value
    payload["stats"] = report.stats.model_dump()
    for category_payload, category in zip(payload["categories"], report.categories):
        category_payload["status"] = category.status.value
    return payload


app = create_app()
