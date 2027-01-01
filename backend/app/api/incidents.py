"""Correlation & Incident API endpoints."""
from __future__ import annotations

from datetime import datetime, timezone
import time
from typing import Optional
from urllib.parse import urlparse

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.core.events import publish_event
from app.core.schemas import CorrelateRequest, IncidentResponse
from app.db.database import get_db
from app.db.models import IncidentNoteRecord, IncidentRecord, LatencyRecord, UrlRecord
from app.engines.correlation.engine import correlate_message_to_incident, incident_to_dict
from app.engines.correlation.killchain import (
    build_killchain_graph,
    build_stix_bundle,
    compute_blast_radius,
    execute_auto_contain,
)
from app.reports.exporter import render_incident_html, render_incident_markdown

router = APIRouter(prefix="/api", tags=["Incidents & Correlation"])

VALID_STATUSES = {"OPEN", "INVESTIGATING", "CONTAINED", "RESOLVED", "FALSE_POSITIVE"}


class IncidentStatusUpdate(BaseModel):
    status: str = Field(..., description="OPEN | INVESTIGATING | CONTAINED | RESOLVED | FALSE_POSITIVE")


class IncidentNoteIn(BaseModel):
    author: Optional[str] = "SOC Analyst"
    note: str = Field(..., min_length=1, max_length=2000)


@router.post("/correlate", response_model=IncidentResponse)
def correlate(req: CorrelateRequest, db: Session = Depends(get_db)):
    t0 = time.perf_counter()
    try:
        inc = correlate_message_to_incident(db, req.message_id, window_hours=req.window_hours)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc))
    ms = round((time.perf_counter() - t0) * 1000, 2)
    db.add(LatencyRecord(operation="correlate", latency_ms=ms))
    db.commit()
    data = incident_to_dict(inc)
    publish_event("incident_created", {"incident_id": data["id"], "incident_code": data["incident_code"], "severity": data["severity"], "entity": data["entity"]})
    return data


@router.get("/incidents")
def list_incidents(db: Session = Depends(get_db)):
    rows = db.query(IncidentRecord).order_by(IncidentRecord.id.desc()).all()
    return [incident_to_dict(r) for r in rows]


@router.get("/incidents/{incident_id}", response_model=IncidentResponse)
def get_incident(incident_id: int, db: Session = Depends(get_db)):
    inc = db.query(IncidentRecord).filter(IncidentRecord.id == incident_id).first()
    if not inc:
        raise HTTPException(status_code=404, detail="Incident not found.")
    return incident_to_dict(inc)


@router.get("/incidents/{incident_id}/report")
def get_incident_report(
    incident_id: int,
    format: str = Query(default="json", pattern="^(json|html|md)$"),
    db: Session = Depends(get_db),
):
    inc = db.query(IncidentRecord).filter(IncidentRecord.id == incident_id).first()
    if not inc:
        raise HTTPException(status_code=404, detail="Incident not found.")
    data = incident_to_dict(inc)
    if format == "html":
        return HTMLResponse(content=render_incident_html(data))
    if format == "md":
        return PlainTextResponse(content=render_incident_markdown(data), media_type="text/markdown")
    return JSONResponse(content=data)


@router.patch("/incidents/{incident_id}/status")
def update_incident_status(
    incident_id: int,
    req: IncidentStatusUpdate,
    db: Session = Depends(get_db),
):
    status = req.status.strip().upper()
    if status not in VALID_STATUSES:
        raise HTTPException(status_code=400, detail=f"Status must be one of {sorted(VALID_STATUSES)}")
    inc = db.query(IncidentRecord).filter(IncidentRecord.id == incident_id).first()
    if not inc:
        raise HTTPException(status_code=404, detail="Incident not found.")
    inc.status = status
    inc.updated_at = datetime.now(timezone.utc)
    db.commit()
    db.refresh(inc)
    data = incident_to_dict(inc)
    publish_event("incident_updated", {"incident_id": data["id"], "incident_code": data["incident_code"], "status": status})
    return data


@router.get("/incidents/{incident_id}/notes")
def list_incident_notes(incident_id: int, db: Session = Depends(get_db)):
    inc = db.query(IncidentRecord).filter(IncidentRecord.id == incident_id).first()
    if not inc:
        raise HTTPException(status_code=404, detail="Incident not found.")
    rows = (
        db.query(IncidentNoteRecord)
        .filter(IncidentNoteRecord.incident_id == incident_id)
        .order_by(IncidentNoteRecord.id.desc())
        .all()
    )
    return [
        {
            "id": r.id,
            "incident_id": r.incident_id,
            "author": r.author,
            "note": r.note,
            "created_at": r.created_at.isoformat(timespec="seconds") if r.created_at else "",
        }
        for r in rows
    ]


@router.post("/incidents/{incident_id}/notes")
def add_incident_note(incident_id: int, req: IncidentNoteIn, db: Session = Depends(get_db)):
    inc = db.query(IncidentRecord).filter(IncidentRecord.id == incident_id).first()
    if not inc:
        raise HTTPException(status_code=404, detail="Incident not found.")
    rec = IncidentNoteRecord(
        incident_id=incident_id,
        author=(req.author or "SOC Analyst").strip(),
        note=req.note.strip(),
    )
    db.add(rec)
    db.commit()
    db.refresh(rec)
    return {
        "id": rec.id,
        "incident_id": rec.incident_id,
        "author": rec.author,
        "note": rec.note,
        "created_at": rec.created_at.isoformat(timespec="seconds") if rec.created_at else "",
    }


@router.get("/incidents/{incident_id}/playbook")
def get_containment_playbook(incident_id: int, db: Session = Depends(get_db)):
    inc = db.query(IncidentRecord).filter(IncidentRecord.id == incident_id).first()
    if not inc:
        raise HTTPException(status_code=404, detail="Incident not found.")

    domains = []
    if inc.message_id:
        urls = db.query(UrlRecord).filter(UrlRecord.message_id == inc.message_id).all()
        for u in urls:
            host = (urlparse(u.final_url).hostname or "").lower()
            if host and host not in domains:
                domains.append(host)

    firewall_rules = [f"deny dst_domain == \"{d}\"  # {inc.incident_code}" for d in domains] or [
        f"# No external domains extracted; monitor entity {inc.entity}"
    ]
    domain_clause = " OR ".join(f'url.domain == "{d}"' for d in domains) if domains else 'event.category == "authentication"'
    siem_query = f'entity="{inc.entity}" AND ({domain_clause} OR risk_score >= 0.6)'

    remediation_steps = [
        f"Revoke active SSO/OAuth sessions for user '{inc.entity}'",
        f"Force password reset & MFA re-enrollment for '{inc.entity}'",
        "Quarantine matching inbound messages across mail gateway",
    ]
    if domains:
        remediation_steps.append(f"Push {len(domains)} domain(s) to DNS sinkhole / secure web gateway blocklist")

    return {
        "incident_id": inc.id,
        "incident_code": inc.incident_code,
        "entity": inc.entity,
        "severity": inc.severity,
        "domains": domains,
        "firewall_rules": firewall_rules,
        "siem_query": siem_query,
        "remediation_steps": remediation_steps,
    }


@router.get("/incidents/{incident_id}/graph")
def get_incident_killchain_graph(incident_id: int, db: Session = Depends(get_db)):
    inc = db.query(IncidentRecord).filter(IncidentRecord.id == incident_id).first()
    if not inc:
        raise HTTPException(status_code=404, detail="Incident not found.")
    return build_killchain_graph(db, inc)


@router.get("/incidents/{incident_id}/blast-radius")
def get_incident_blast_radius(incident_id: int, db: Session = Depends(get_db)):
    inc = db.query(IncidentRecord).filter(IncidentRecord.id == incident_id).first()
    if not inc:
        raise HTTPException(status_code=404, detail="Incident not found.")
    return compute_blast_radius(db, inc)


@router.post("/incidents/{incident_id}/auto-contain")
def auto_contain_campaign(incident_id: int, db: Session = Depends(get_db)):
    inc = db.query(IncidentRecord).filter(IncidentRecord.id == incident_id).first()
    if not inc:
        raise HTTPException(status_code=404, detail="Incident not found.")
    res = execute_auto_contain(db, inc)
    publish_event("incident_updated", {
        "incident_id": inc.id,
        "incident_code": inc.incident_code,
        "status": "CONTAINED",
        "soar": True,
    })
    return res


@router.get("/incidents/{incident_id}/stix")
def export_incident_stix(incident_id: int, db: Session = Depends(get_db)):
    inc = db.query(IncidentRecord).filter(IncidentRecord.id == incident_id).first()
    if not inc:
        raise HTTPException(status_code=404, detail="Incident not found.")
    return JSONResponse(content=build_stix_bundle(db, inc))
