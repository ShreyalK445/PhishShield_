"""Audit Trail API (/api/v3/audit)."""
from __future__ import annotations

import json
from typing import Optional

from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from app.db.database import get_db
from app.db.models import AuditEventRecord

router = APIRouter(prefix="/api/v3/audit", tags=["Audit Logs (v3)"])


@router.get("")
def list_audit_events(
    actor: Optional[str] = None,
    action: Optional[str] = None,
    status: Optional[str] = None,
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
):
    q = db.query(AuditEventRecord)
    if actor:
        q = q.filter(AuditEventRecord.actor.ilike(f"%{actor.strip()}%"))
    if action:
        q = q.filter(AuditEventRecord.action.ilike(f"%{action.strip()}%"))
    if status:
        q = q.filter(AuditEventRecord.status == status.strip().lower())
    total = q.count()
    rows = q.order_by(AuditEventRecord.id.desc()).offset(offset).limit(limit).all()
    return {
        "total": total,
        "items": [
            {
                "id": r.id,
                "actor": r.actor,
                "role": r.role,
                "action": r.action,
                "resource_type": r.resource_type,
                "resource_id": r.resource_id,
                "status": r.status,
                "detail": json.loads(r.detail_json or "{}"),
                "ip_address": r.ip_address,
                "created_at": r.created_at.isoformat(timespec="seconds") if r.created_at else "",
            }
            for r in rows
        ],
    }
