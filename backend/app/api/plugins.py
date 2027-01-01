"""Plugin Management & Execution API."""
from __future__ import annotations

from typing import Any, Dict, Optional
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from sqlalchemy.orm import Session

from app.db.database import get_db
from app.db.models import IncidentRecord
from app.engines.correlation.engine import incident_to_dict
from app.plugins.builtins import PLUGIN_REGISTRY

router = APIRouter(prefix="/api/plugins", tags=["Plugins"])


class PluginRunRequest(BaseModel):
    url: Optional[str] = ""
    text: Optional[str] = ""
    subject: Optional[str] = ""
    incident_id: Optional[int] = None


@router.get("")
def list_plugins():
    return [p.info() for p in PLUGIN_REGISTRY.values()]


@router.post("/{plugin_id}/toggle")
def toggle_plugin(plugin_id: str):
    p = PLUGIN_REGISTRY.get(plugin_id)
    if not p:
        raise HTTPException(status_code=404, detail="Plugin not found.")
    p.enabled = not p.enabled
    return p.info()


@router.post("/{plugin_id}/run")
def run_plugin(plugin_id: str, req: PluginRunRequest, db: Session = Depends(get_db)):
    p = PLUGIN_REGISTRY.get(plugin_id)
    if not p:
        raise HTTPException(status_code=404, detail="Plugin not found.")
    if not p.enabled:
        raise HTTPException(status_code=400, detail="Plugin is currently disabled.")

    ctx: Dict[str, Any] = {
        "url": req.url or "",
        "text": req.text or "",
        "subject": req.subject or "",
    }
    if req.incident_id is not None:
        inc = db.query(IncidentRecord).filter(IncidentRecord.id == req.incident_id).first()
        if inc:
            ctx["incident"] = incident_to_dict(inc)
    elif p.kind == "soar":
        latest = db.query(IncidentRecord).order_by(IncidentRecord.id.desc()).first()
        if latest:
            ctx["incident"] = incident_to_dict(latest)

    return p.execute(ctx)
