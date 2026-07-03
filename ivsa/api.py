"""API FastAPI locale — enveloppe HTTP de sip_parser / diff_engine / sip_analyzer_ai.

Trois endpoints, en miroir strict des trois CLI existantes, API stateless (le
client repasse lui-même les instantanés JSON obtenus d'un appel précédent) :

    POST /analyze  — upload d'un .pcapng            -> AuditSnapshot (JSON)
    POST /diff     — deux AuditSnapshot (JSON)       -> DriftReport (JSON)
    POST /report   — un AuditSnapshot (JSON)         -> rapport Markdown (via Ollama)

Lancement (développement) :

    uvicorn ivsa.api:app --reload --host 127.0.0.1 --port 8000
"""

from __future__ import annotations

import logging
import tempfile
from pathlib import Path
from typing import Any

from fastapi import FastAPI, File, Request, UploadFile
from fastapi.responses import JSONResponse
from pydantic import BaseModel

from ivsa.core.exceptions import ConfigError, IvsaError, OllamaError, PcapParsingError, SnapshotError
from ivsa.diff_engine import DriftReport, diff_snapshots
from ivsa.sip_analyzer_ai import build_audit_report
from ivsa.sip_parser import AuditSnapshot, analyze_pcap

logger = logging.getLogger("ivsa.api")

app = FastAPI(
    title="IVSA API",
    description="API locale d'audit de conformité/sécurité de Trunks SIP ToIP.",
    version="1.0.0",
)


class DiffRequest(BaseModel):
    baseline: AuditSnapshot
    current: AuditSnapshot


class ReportRequest(BaseModel):
    snapshot: AuditSnapshot
    model: str | None = None
    ollama_url: str | None = None


class ReportResponse(BaseModel):
    markdown: str


@app.post("/analyze", response_model=AuditSnapshot)
def analyze(pcap: UploadFile = File(...)) -> AuditSnapshot:
    logger.info("Analyse de la capture uploadée : %s", pcap.filename)
    with tempfile.NamedTemporaryFile(suffix=".pcapng", delete=False) as tmp:
        tmp_path = Path(tmp.name)
        tmp.write(pcap.file.read())

    try:
        return analyze_pcap(tmp_path)
    finally:
        tmp_path.unlink(missing_ok=True)


@app.post("/diff", response_model=DriftReport)
def diff(payload: DiffRequest) -> DriftReport:
    logger.info("Comparaison de deux instantanés (diff)...")
    return diff_snapshots(payload.baseline, payload.current)


@app.post("/report", response_model=ReportResponse)
def report(payload: ReportRequest) -> ReportResponse:
    kwargs: dict[str, Any] = {}
    if payload.model is not None:
        kwargs["model"] = payload.model
    if payload.ollama_url is not None:
        kwargs["base_url"] = payload.ollama_url

    logger.info("Génération du rapport IA (modèle=%s)...", payload.model or "défaut")
    snapshot_dict = payload.snapshot.model_dump(mode="json")
    markdown = build_audit_report(snapshot_dict, **kwargs)
    return ReportResponse(markdown=markdown)


_ERROR_STATUS_MAP: dict[type[IvsaError], int] = {
    PcapParsingError: 400,
    SnapshotError: 400,
    ConfigError: 400,
}


def _status_for(exc: IvsaError) -> int:
    for exc_type, status_code in _ERROR_STATUS_MAP.items():
        if isinstance(exc, exc_type):
            return status_code
    if isinstance(exc, OllamaError):
        return 504 if "délai" in str(exc).lower() else 502
    return 500


@app.exception_handler(IvsaError)
def handle_ivsa_error(request: Request, exc: IvsaError) -> JSONResponse:
    status_code = _status_for(exc)
    logger.error("%s %s -> %d : %s", request.method, request.url.path, status_code, exc)
    return JSONResponse(status_code=status_code, content={"error": type(exc).__name__, "message": str(exc)})


@app.exception_handler(Exception)
def handle_unexpected_error(request: Request, exc: Exception) -> JSONResponse:
    logger.exception("Erreur interne inattendue sur %s %s", request.method, request.url.path)
    return JSONResponse(
        status_code=500,
        content={"error": "InternalServerError", "message": "Erreur interne. Consultez les journaux serveur."},
    )


if __name__ == "__main__":
    import uvicorn

    logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(name)s: %(message)s")
    uvicorn.run(app, host="127.0.0.1", port=8000)
