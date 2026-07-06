"""Espace de travail persistant de l'interface web IVSA.

Chaque capture uploadée est stockée dans un répertoire dédié du workspace :

    <workspace>/captures/<id>/
        capture.pcapng      # la capture originale
        meta.json           # métadonnées + statut du job d'analyse
        snapshot.json       # AuditSnapshot produit par ivsa.sip_parser
        campaign.json       # dernier résultat de campagne (optionnel)
        audit.json          # dernier audit de conformité (optionnel)

L'analyse est exécutée dans un thread d'arrière-plan ; le statut du job est
consultable par polling (`processing` -> `done` / `error`), à la manière des
plateformes d'analyse PCAP self-hosted.
"""

from __future__ import annotations

import json
import os
import shutil
import threading
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

_DEFAULT_WORKSPACE = Path.home() / ".ivsa" / "workspace"


def default_workspace() -> Path:
    env_value = os.environ.get("IVSA_WORKSPACE")
    return Path(env_value) if env_value else _DEFAULT_WORKSPACE


class CaptureStore:
    """Stockage disque des captures et de leurs artefacts d'analyse."""

    def __init__(self, workspace: str | Path | None = None):
        self.workspace = Path(workspace) if workspace else default_workspace()
        self.captures_dir = self.workspace / "captures"
        self.captures_dir.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()

    # ------------------------------------------------------------- Chemins
    def capture_dir(self, capture_id: str) -> Path:
        return self.captures_dir / capture_id

    def pcap_path(self, capture_id: str) -> Path:
        return self.capture_dir(capture_id) / "capture.pcapng"

    def _meta_path(self, capture_id: str) -> Path:
        return self.capture_dir(capture_id) / "meta.json"

    def snapshot_path(self, capture_id: str) -> Path:
        return self.capture_dir(capture_id) / "snapshot.json"

    def campaign_path(self, capture_id: str) -> Path:
        return self.capture_dir(capture_id) / "campaign.json"

    def audit_path(self, capture_id: str) -> Path:
        return self.capture_dir(capture_id) / "audit.json"

    # ------------------------------------------------------------ Création
    def create_capture(self, filename: str, content: bytes) -> dict[str, Any]:
        capture_id = uuid.uuid4().hex[:12]
        capture_dir = self.capture_dir(capture_id)
        capture_dir.mkdir(parents=True, exist_ok=False)
        self.pcap_path(capture_id).write_bytes(content)
        meta = {
            "id": capture_id,
            "filename": filename,
            "uploaded_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "size_bytes": len(content),
            "status": "processing",
            "error": None,
        }
        self.write_meta(capture_id, meta)
        return meta

    # ----------------------------------------------------------- Métadonnées
    def read_meta(self, capture_id: str) -> dict[str, Any] | None:
        path = self._meta_path(capture_id)
        if not path.is_file():
            return None
        try:
            return json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return None

    def write_meta(self, capture_id: str, meta: dict[str, Any]) -> None:
        with self._lock:
            self._meta_path(capture_id).write_text(
                json.dumps(meta, ensure_ascii=False, indent=2), encoding="utf-8"
            )

    def update_meta(self, capture_id: str, **fields: Any) -> dict[str, Any] | None:
        meta = self.read_meta(capture_id)
        if meta is None:
            return None
        meta.update(fields)
        self.write_meta(capture_id, meta)
        return meta

    # ------------------------------------------------------------- Snapshot
    def write_snapshot(self, capture_id: str, snapshot_json: str) -> None:
        self.snapshot_path(capture_id).write_text(snapshot_json, encoding="utf-8")

    def read_snapshot(self, capture_id: str) -> dict[str, Any] | None:
        path = self.snapshot_path(capture_id)
        if not path.is_file():
            return None
        try:
            return json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return None

    # ------------------------------------------------------------- Campagne
    def write_campaign(self, capture_id: str, campaign_json: str) -> None:
        self.campaign_path(capture_id).write_text(campaign_json, encoding="utf-8")

    def read_campaign(self, capture_id: str) -> dict[str, Any] | None:
        path = self.campaign_path(capture_id)
        if not path.is_file():
            return None
        try:
            return json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return None

    # ------------------------------------------------------------------ Audit
    def write_audit(self, capture_id: str, audit_json: str) -> None:
        self.audit_path(capture_id).write_text(audit_json, encoding="utf-8")

    def read_audit(self, capture_id: str) -> dict[str, Any] | None:
        path = self.audit_path(capture_id)
        if not path.is_file():
            return None
        try:
            return json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return None

    # --------------------------------------------------------------- Listing
    def list_captures(self) -> list[dict[str, Any]]:
        metas = []
        for entry in sorted(self.captures_dir.iterdir()) if self.captures_dir.is_dir() else []:
            if not entry.is_dir():
                continue
            meta = self.read_meta(entry.name)
            if meta is not None:
                metas.append(meta)
        metas.sort(key=lambda m: m.get("uploaded_at") or "", reverse=True)
        return metas

    def delete_capture(self, capture_id: str) -> bool:
        capture_dir = self.capture_dir(capture_id)
        if not capture_dir.is_dir():
            return False
        shutil.rmtree(capture_dir, ignore_errors=True)
        return True
