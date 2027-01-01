"""Notification Center API (/api/v3/notifications)."""
from __future__ import annotations

from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from app.db.database import get_db
from app.db.models import CaseRecord, NotificationRecord
from app.services.audit import push_notification

router = APIRouter(prefix="/api/v3/notifications", tags=["Notifications (v3)"])


def _serialize(r: NotificationRecord) -> dict:
    return {
        "id": r.id,
        "target_role": r.target_role,
        "title": r.title,
        "body": r.body,
        "category": r.category,
        "severity": r.severity,
        "link_page": r.link_page,
        "is_read": bool(r.is_read),
        "created_at": r.created_at.isoformat(timespec="seconds") if r.created_at else "",
    }


@router.get("")
def list_notifications(db: Session = Depends(get_db)):
    rows = db.query(NotificationRecord).order_by(NotificationRecord.id.desc()).limit(50).all()
    unread = sum(1 for r in rows if not r.is_read)
    return {"unread_count": unread, "items": [_serialize(r) for r in rows]}


@router.post("/{notif_id}/read")
def mark_read(notif_id: int, db: Session = Depends(get_db)):
    rec = db.query(NotificationRecord).filter(NotificationRecord.id == notif_id).first()
    if not rec:
        raise HTTPException(status_code=404, detail="Notification not found.")
    rec.is_read = True
    db.commit()
    return _serialize(rec)


@router.post("/read-all")
def mark_all_read(db: Session = Depends(get_db)):
    db.query(NotificationRecord).filter(NotificationRecord.is_read == False).update({"is_read": True})  # noqa: E712
    db.commit()
    return {"status": "all_read"}


@router.post("/check-sla")
def check_sla_reminders(db: Session = Depends(get_db)):
    now = datetime.now(timezone.utc)
    overdue = 0
    for c in db.query(CaseRecord).filter(CaseRecord.status != "CLOSED").all():
        if c.sla_due_at:
            due = c.sla_due_at if c.sla_due_at.tzinfo else c.sla_due_at.replace(tzinfo=timezone.utc)
            if due < now:
                overdue += 1
                push_notification(
                    db,
                    title=f"SLA Breached: {c.case_code}",
                    body=f"Case '{c.title}' assigned to {c.assignee} exceeded its SLA deadline.",
                    category="sla",
                    severity="CRITICAL",
                    target_role="manager",
                    link_page="cases",
                )
    db.commit()
    return {"overdue_cases": overdue}
