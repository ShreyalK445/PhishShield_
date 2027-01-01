"""Audit Logging & Notification helper services."""
from __future__ import annotations

import json
from typing import Any, Dict, Optional

from sqlalchemy.orm import Session

from app.core.events import publish_event
from app.db.models import AuditEventRecord, NotificationRecord


def log_audit_event(
    db: Session,
    *,
    actor: str = "system",
    role: str = "system",
    action: str,
    resource_type: str = "",
    resource_id: str = "",
    status: str = "success",
    detail: Optional[Dict[str, Any]] = None,
    ip_address: str = "",
    commit: bool = False,
) -> AuditEventRecord:
    rec = AuditEventRecord(
        actor=actor,
        role=role,
        action=action,
        resource_type=resource_type,
        resource_id=str(resource_id),
        status=status,
        detail_json=json.dumps(detail or {}),
        ip_address=ip_address,
    )
    db.add(rec)
    if commit:
        db.commit()
        db.refresh(rec)
    return rec


def push_notification(
    db: Session,
    *,
    title: str,
    body: str = "",
    category: str = "incident",
    severity: str = "MEDIUM",
    target_role: str = "all",
    link_page: str = "dashboard",
    commit: bool = False,
) -> NotificationRecord:
    rec = NotificationRecord(
        target_role=target_role,
        title=title,
        body=body,
        category=category,
        severity=severity,
        link_page=link_page,
        is_read=False,
    )
    db.add(rec)
    if commit:
        db.commit()
        db.refresh(rec)
    publish_event("notification", {
        "title": title,
        "category": category,
        "severity": severity,
        "target_role": target_role,
    })
    return rec
