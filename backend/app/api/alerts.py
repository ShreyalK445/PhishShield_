"""Intelligent Alert Management API: deduplication, grouping, lifecycle (/api/v3/alerts)."""
from __future__ import annotations

from collections import defaultdict
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.core.security import optional_auth
from app.db.database import get_db
from app.db.models import AlertRecord, UserRecord
from app.services.audit import log_audit_event

router = APIRouter(prefix="/api/v3/alerts", tags=["Intelligent Alerts (v3)"])


class AlertUpdateIn(BaseModel):
    status: Optional[str] = Field(default=None, pattern="^(NEW|ACKNOWLEDGED|ESCALATED|RESOLVED|DISMISSED)$")
    assignee: Optional[str] = Field(default=None, max_length=128)
    severity: Optional[str] = Field(default=None, pattern="^(CRITICAL|HIGH|MEDIUM|LOW)$")


def _serialize(a: AlertRecord) -> dict:
    return {
        "id": a.id,
        "incident_id": a.incident_id,
        "alert_type": a.alert_type,
        "title": a.title,
        "entity": a.entity,
        "severity": a.severity,
        "risk_score": round(float(a.risk_score or 0.0), 3),
        "explanation": a.explanation,
        "timestamp": a.timestamp,
        "status": getattr(a, "status", None) or "NEW",
        "assignee": getattr(a, "assignee", None) or "unassigned",
        "occurrence_count": getattr(a, "occurrence_count", None) or 1,
    }


@router.get("")
def list_alerts(
    severity: Optional[str] = None,
    status: Optional[str] = None,
    db: Session = Depends(get_db),
):
    q = db.query(AlertRecord)
    if severity:
        q = q.filter(AlertRecord.severity == severity.upper())
    if status:
        q = q.filter(AlertRecord.status == status.upper())
    rows = q.order_by(AlertRecord.risk_score.desc(), AlertRecord.id.desc()).all()
    items = [_serialize(r) for r in rows]

    groups = defaultdict(int)
    for it in items:
        groups[f"{it['entity'] or 'unknown'} | {it['alert_type']}"] += it["occurrence_count"]
    return {
        "total": len(items),
        "items": items,
        "grouped_counts": [{"group": k, "count": v} for k, v in sorted(groups.items(), key=lambda x: -x[1])[:12]],
    }


@router.patch("/{alert_id}")
def update_alert(
    alert_id: int,
    req: AlertUpdateIn,
    user: Optional[UserRecord] = Depends(optional_auth),
    db: Session = Depends(get_db),
):
    rec = db.query(AlertRecord).filter(AlertRecord.id == alert_id).first()
    if not rec:
        raise HTTPException(status_code=404, detail="Alert not found.")
    if req.status:
        rec.status = req.status
    if req.assignee:
        rec.assignee = req.assignee.strip()
    if req.severity:
        rec.severity = req.severity
    log_audit_event(db, actor=user.username if user else "api", role=user.role if user else "analyst",
                    action="alert.updated", resource_type="alert", resource_id=alert_id,
                    detail=req.model_dump(exclude_none=True))
    db.commit()
    db.refresh(rec)
    return _serialize(rec)


@router.post("/deduplicate")
def deduplicate_alerts(
    user: Optional[UserRecord] = Depends(optional_auth),
    db: Session = Depends(get_db),
):
    rows = db.query(AlertRecord).order_by(AlertRecord.id.asc()).all()
    seen = {}
    removed = 0
    for r in rows:
        key = f"{(r.alert_type or '').lower()}|{(r.entity or '').lower()}|{(r.title or '').lower()}"
        if key in seen:
            keeper = seen[key]
            keeper.occurrence_count = (keeper.occurrence_count or 1) + (r.occurrence_count or 1)
            keeper.risk_score = max(float(keeper.risk_score or 0.0), float(r.risk_score or 0.0))
            db.delete(r)
            removed += 1
        else:
            seen[key] = r
    log_audit_event(db, actor=user.username if user else "api", role=user.role if user else "analyst",
                    action="alert.deduplicated", resource_type="alert", detail={"collapsed": removed})
    db.commit()
    return {"collapsed": removed, "remaining": len(seen)}
