"""SOC Case Management API with SLA deadlines, assignment & escalation (/api/v3/cases)."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.core.security import optional_auth
from app.db.database import get_db
from app.db.models import CaseNoteRecord, CaseRecord, IncidentRecord, UserRecord
from app.services.audit import log_audit_event, push_notification

router = APIRouter(prefix="/api/v3/cases", tags=["SOC Case Management (v3)"])

SLA_HOURS = {"CRITICAL": 4, "HIGH": 12, "MEDIUM": 24, "LOW": 72}
VALID_CASE_STATUSES = {"OPEN", "IN_PROGRESS", "ESCALATED", "CLOSED"}


class CaseCreateIn(BaseModel):
    title: str = Field(..., min_length=3, max_length=512)
    incident_id: Optional[int] = None
    assignee: str = Field(default="analyst", max_length=128)
    priority: str = Field(default="HIGH", pattern="^(CRITICAL|HIGH|MEDIUM|LOW)$")
    description: str = Field(default="", max_length=3000)


class CaseUpdateIn(BaseModel):
    status: Optional[str] = Field(default=None, pattern="^(OPEN|IN_PROGRESS|ESCALATED|CLOSED)$")
    assignee: Optional[str] = Field(default=None, max_length=128)
    priority: Optional[str] = Field(default=None, pattern="^(CRITICAL|HIGH|MEDIUM|LOW)$")
    resolution: Optional[str] = Field(default=None, max_length=3000)


class CaseNoteIn(BaseModel):
    note: str = Field(..., min_length=1, max_length=2000)
    author: Optional[str] = None


def _serialize(r: CaseRecord) -> dict:
    now = datetime.now(timezone.utc)
    sla_overdue = False
    if r.sla_due_at and r.status != "CLOSED":
        due = r.sla_due_at if r.sla_due_at.tzinfo else r.sla_due_at.replace(tzinfo=timezone.utc)
        sla_overdue = due < now
    return {
        "id": r.id,
        "case_code": r.case_code,
        "title": r.title,
        "incident_id": r.incident_id,
        "assignee": r.assignee,
        "priority": r.priority,
        "status": r.status,
        "sla_due_at": r.sla_due_at.isoformat(timespec="seconds") if r.sla_due_at else "",
        "sla_overdue": sla_overdue,
        "description": r.description or "",
        "resolution": r.resolution or "",
        "created_by": r.created_by,
        "created_at": r.created_at.isoformat(timespec="seconds") if r.created_at else "",
        "updated_at": r.updated_at.isoformat(timespec="seconds") if r.updated_at else "",
    }


@router.get("")
def list_cases(
    status: Optional[str] = None,
    priority: Optional[str] = None,
    assignee: Optional[str] = None,
    db: Session = Depends(get_db),
):
    q = db.query(CaseRecord)
    if status:
        q = q.filter(CaseRecord.status == status.upper())
    if priority:
        q = q.filter(CaseRecord.priority == priority.upper())
    if assignee:
        q = q.filter(CaseRecord.assignee == assignee)
    return [_serialize(r) for r in q.order_by(CaseRecord.id.desc()).all()]


@router.post("")
def create_case(
    req: CaseCreateIn,
    user: Optional[UserRecord] = Depends(optional_auth),
    db: Session = Depends(get_db),
):
    if req.incident_id is not None:
        if not db.query(IncidentRecord).filter(IncidentRecord.id == req.incident_id).first():
            raise HTTPException(status_code=404, detail="Linked incident not found.")
    count = db.query(CaseRecord).count() + 1
    code = f"CASE-{datetime.now(timezone.utc).strftime('%Y%m')}-{count:04d}"
    sla_due = datetime.now(timezone.utc) + timedelta(hours=SLA_HOURS.get(req.priority, 24))
    actor = user.username if user else "soc_analyst"
    rec = CaseRecord(
        case_code=code,
        title=req.title.strip(),
        incident_id=req.incident_id,
        assignee=req.assignee.strip(),
        priority=req.priority,
        status="OPEN",
        sla_due_at=sla_due,
        description=req.description.strip(),
        created_by=actor,
    )
    db.add(rec)
    db.flush()
    log_audit_event(db, actor=actor, role=user.role if user else "analyst", action="case.created",
                    resource_type="case", resource_id=code, detail={"priority": req.priority, "assignee": req.assignee})
    push_notification(db, title=f"New Case Assigned: {code}", body=f"{req.title} → {req.assignee}",
                      category="assignment", severity=req.priority, link_page="cases")
    db.commit()
    db.refresh(rec)
    return _serialize(rec)


@router.patch("/{case_id}")
def update_case(
    case_id: int,
    req: CaseUpdateIn,
    user: Optional[UserRecord] = Depends(optional_auth),
    db: Session = Depends(get_db),
):
    rec = db.query(CaseRecord).filter(CaseRecord.id == case_id).first()
    if not rec:
        raise HTTPException(status_code=404, detail="Case not found.")
    if req.status:
        rec.status = req.status
    if req.assignee:
        rec.assignee = req.assignee.strip()
    if req.priority:
        rec.priority = req.priority
    if req.resolution is not None:
        rec.resolution = req.resolution.strip()
    rec.updated_at = datetime.now(timezone.utc)
    actor = user.username if user else "soc_analyst"
    log_audit_event(db, actor=actor, role=user.role if user else "analyst", action="case.updated",
                    resource_type="case", resource_id=rec.case_code, detail=req.model_dump(exclude_none=True))
    if req.status == "ESCALATED":
        push_notification(db, title=f"Case Escalated: {rec.case_code}", body=rec.title,
                          category="sla", severity="CRITICAL", target_role="manager", link_page="cases")
    db.commit()
    db.refresh(rec)
    return _serialize(rec)


@router.get("/{case_id}/notes")
def list_case_notes(case_id: int, db: Session = Depends(get_db)):
    if not db.query(CaseRecord).filter(CaseRecord.id == case_id).first():
        raise HTTPException(status_code=404, detail="Case not found.")
    rows = db.query(CaseNoteRecord).filter(CaseNoteRecord.case_id == case_id).order_by(CaseNoteRecord.id.desc()).all()
    return [
        {"id": r.id, "case_id": r.case_id, "author": r.author, "note": r.note,
         "created_at": r.created_at.isoformat(timespec="seconds") if r.created_at else ""}
        for r in rows
    ]


@router.post("/{case_id}/notes")
def add_case_note(
    case_id: int,
    req: CaseNoteIn,
    user: Optional[UserRecord] = Depends(optional_auth),
    db: Session = Depends(get_db),
):
    if not db.query(CaseRecord).filter(CaseRecord.id == case_id).first():
        raise HTTPException(status_code=404, detail="Case not found.")
    author = req.author or (user.full_name or user.username if user else "SOC Analyst")
    rec = CaseNoteRecord(case_id=case_id, author=author, note=req.note.strip())
    db.add(rec)
    db.commit()
    db.refresh(rec)
    return {
        "id": rec.id, "case_id": rec.case_id, "author": rec.author, "note": rec.note,
        "created_at": rec.created_at.isoformat(timespec="seconds") if rec.created_at else "",
    }
