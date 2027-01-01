"""Advanced SOAR Automation: Playbooks, Approval Gate, Evidence Capture & Rollback (/api/v3/soar)."""
from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import List, Optional

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.api.evidence import store_evidence_bytes
from app.core.security import optional_auth, require_roles
from app.db.database import get_db
from app.db.models import IncidentNoteRecord, IncidentRecord, IocListRecord, PlaybookRunRecord, UserRecord
from app.engines.correlation.engine import incident_to_dict
from app.engines.correlation.killchain import compute_blast_radius
from app.services.audit import log_audit_event, push_notification

router = APIRouter(prefix="/api/v3/soar", tags=["SOAR Automation (v3)"])

PLAYBOOKS = [
    {
        "id": "pb_evidence_snapshot",
        "name": "Automated Forensic Evidence Capture",
        "risk_level": "LOW",
        "requires_approval": False,
        "description": "Snapshots incident JSON, timeline, and IOCs into the SHA-256 Evidence Vault.",
        "actions": ["Snapshot incident telemetry", "Compute SHA-256 hash", "Record chain-of-custody"],
    },
    {
        "id": "pb_campaign_contain",
        "name": "Quishing Campaign Containment",
        "risk_level": "HIGH",
        "requires_approval": True,
        "description": "Marks campaign incidents CONTAINED and pushes extracted IOCs to the SOC Blocklist.",
        "actions": ["Compute blast radius", "Contain linked incidents", "Blocklist campaign domains", "Log audit trail"],
    },
    {
        "id": "pb_escalate_manager",
        "name": "Executive Escalation & Notification",
        "risk_level": "MEDIUM",
        "requires_approval": False,
        "description": "Escalates high-risk incidents to Security Manager and broadcasts a priority notification.",
        "actions": ["Set incident status INVESTIGATING", "Notify Security Manager", "Add escalation audit note"],
    },
]


class PlaybookRunRequest(BaseModel):
    playbook_id: str
    incident_id: Optional[int] = None
    mode: str = Field(default="SIMULATION", pattern="^(SIMULATION|LIVE)$")


def _serialize_run(r: PlaybookRunRecord) -> dict:
    return {
        "id": r.id,
        "playbook_id": r.playbook_id,
        "playbook_name": r.playbook_name,
        "incident_id": r.incident_id,
        "mode": r.mode,
        "status": r.status,
        "triggered_by": r.triggered_by,
        "approved_by": r.approved_by,
        "actions": json.loads(r.actions_json or "[]"),
        "result": json.loads(r.result_json or "{}"),
        "rollback": json.loads(r.rollback_json or "{}"),
        "created_at": r.created_at.isoformat(timespec="seconds") if r.created_at else "",
    }


def _execute_playbook(db: Session, pb: dict, inc: IncidentRecord, actor: str, role: str, mode: str) -> tuple[dict, dict]:
    result = {"mode": mode, "incident_code": inc.incident_code}
    rollback = {"prev_status": inc.status, "added_ioc_ids": []}

    if mode == "SIMULATION":
        result["simulated_actions"] = pb["actions"]
        result["note"] = "Safe simulation complete — zero production state modified."
        return result, rollback

    if pb["id"] == "pb_evidence_snapshot":
        payload = json.dumps(incident_to_dict(inc), indent=2).encode("utf-8")
        ev = store_evidence_bytes(
            db, title=f"SOAR Snapshot — {inc.incident_code}", raw=payload,
            filename=f"{inc.incident_code}_snapshot.json", evidence_type="log_excerpt",
            actor=actor, role=role, incident_id=inc.id, metadata={"playbook": pb["id"]},
        )
        result["evidence_code"] = ev.evidence_code
        result["sha256"] = ev.sha256_hash
    elif pb["id"] == "pb_campaign_contain":
        blast = compute_blast_radius(db, inc)
        inc.status = "CONTAINED"
        inc.updated_at = datetime.now(timezone.utc)
        added_ids = []
        for d in blast["campaign_domains"]:
            exists = db.query(IocListRecord).filter(
                IocListRecord.list_type == "blocklist", IocListRecord.value == d
            ).first()
            if not exists:
                row = IocListRecord(list_type="blocklist", ioc_type="domain", value=d, note=f"SOAR:{inc.incident_code}")
                db.add(row)
                db.flush()
                added_ids.append(row.id)
        rollback["added_ioc_ids"] = added_ids
        result["contained_status"] = "CONTAINED"
        result["blocklisted_domains"] = blast["campaign_domains"]
        db.add(IncidentNoteRecord(incident_id=inc.id, author="SOAR Automation", note=f"Playbook '{pb['name']}' executed by {actor}."))
    elif pb["id"] == "pb_escalate_manager":
        inc.status = "INVESTIGATING"
        db.add(IncidentNoteRecord(incident_id=inc.id, author="SOAR Automation", note=f"Escalated to Security Manager by {actor}."))
        push_notification(db, title=f"SOAR Escalation: {inc.incident_code}", body=inc.title,
                          category="soar", severity="HIGH", target_role="manager", link_page="incidents")
        result["escalated_to"] = "manager"

    return result, rollback


@router.get("/playbooks")
def list_playbooks():
    return PLAYBOOKS


@router.get("/runs")
def list_runs(db: Session = Depends(get_db)):
    rows = db.query(PlaybookRunRecord).order_by(PlaybookRunRecord.id.desc()).limit(100).all()
    return [_serialize_run(r) for r in rows]


@router.post("/run")
def run_playbook(
    req: PlaybookRunRequest,
    user: Optional[UserRecord] = Depends(optional_auth),
    db: Session = Depends(get_db),
):
    pb = next((p for p in PLAYBOOKS if p["id"] == req.playbook_id), None)
    if not pb:
        raise HTTPException(status_code=404, detail="Playbook not found.")
    inc = (
        db.query(IncidentRecord).filter(IncidentRecord.id == req.incident_id).first()
        if req.incident_id else db.query(IncidentRecord).order_by(IncidentRecord.id.desc()).first()
    )
    if not inc:
        raise HTTPException(status_code=404, detail="No incident available for playbook execution.")

    actor = user.username if user else "soc_analyst"
    role = user.role if user else "analyst"

    if req.mode == "LIVE" and pb["requires_approval"] and role not in ("admin", "manager"):
        run = PlaybookRunRecord(
            playbook_id=pb["id"], playbook_name=pb["name"], incident_id=inc.id,
            mode="LIVE", status="PENDING_APPROVAL", triggered_by=actor,
            actions_json=json.dumps(pb["actions"]), result_json="{}", rollback_json="{}",
        )
        db.add(run)
        db.flush()
        push_notification(db, title=f"SOAR Approval Needed: {pb['name']}",
                          body=f"Requested by {actor} for {inc.incident_code}.",
                          category="soar", severity="HIGH", target_role="manager", link_page="soar")
        log_audit_event(db, actor=actor, role=role, action="soar.approval_requested",
                        resource_type="playbook_run", resource_id=run.id)
        db.commit()
        db.refresh(run)
        return _serialize_run(run)

    result, rollback = _execute_playbook(db, pb, inc, actor, role, req.mode)
    run = PlaybookRunRecord(
        playbook_id=pb["id"], playbook_name=pb["name"], incident_id=inc.id,
        mode=req.mode, status="COMPLETED", triggered_by=actor,
        approved_by=actor if req.mode == "LIVE" else None,
        actions_json=json.dumps(pb["actions"]),
        result_json=json.dumps(result),
        rollback_json=json.dumps(rollback),
    )
    db.add(run)
    db.flush()
    log_audit_event(db, actor=actor, role=role, action="soar.executed",
                    resource_type="playbook_run", resource_id=run.id, detail={"playbook": pb["id"], "mode": req.mode})
    db.commit()
    db.refresh(run)
    return _serialize_run(run)


@router.post("/runs/{run_id}/approve")
def approve_playbook_run(
    run_id: int,
    approver: UserRecord = Depends(require_roles("admin", "manager")),
    db: Session = Depends(get_db),
):
    run = db.query(PlaybookRunRecord).filter(PlaybookRunRecord.id == run_id).first()
    if not run:
        raise HTTPException(status_code=404, detail="Playbook run not found.")
    if run.status != "PENDING_APPROVAL":
        raise HTTPException(status_code=400, detail=f"Run is in state '{run.status}', not PENDING_APPROVAL.")
    pb = next((p for p in PLAYBOOKS if p["id"] == run.playbook_id), None)
    inc = db.query(IncidentRecord).filter(IncidentRecord.id == run.incident_id).first()
    if not pb or not inc:
        raise HTTPException(status_code=404, detail="Playbook or incident missing.")

    result, rollback = _execute_playbook(db, pb, inc, approver.username, approver.role, "LIVE")
    run.status = "COMPLETED"
    run.approved_by = approver.username
    run.result_json = json.dumps(result)
    run.rollback_json = json.dumps(rollback)
    log_audit_event(db, actor=approver.username, role=approver.role, action="soar.approved",
                    resource_type="playbook_run", resource_id=run.id)
    db.commit()
    db.refresh(run)
    return _serialize_run(run)


@router.post("/runs/{run_id}/rollback")
def rollback_playbook_run(
    run_id: int,
    user: Optional[UserRecord] = Depends(optional_auth),
    db: Session = Depends(get_db),
):
    run = db.query(PlaybookRunRecord).filter(PlaybookRunRecord.id == run_id).first()
    if not run:
        raise HTTPException(status_code=404, detail="Playbook run not found.")
    if run.status != "COMPLETED":
        raise HTTPException(status_code=400, detail="Only COMPLETED runs can be rolled back.")
    rb = json.loads(run.rollback_json or "{}")
    inc = db.query(IncidentRecord).filter(IncidentRecord.id == run.incident_id).first()
    if inc and rb.get("prev_status"):
        inc.status = rb["prev_status"]
    for ioc_id in rb.get("added_ioc_ids", []):
        row = db.query(IocListRecord).filter(IocListRecord.id == ioc_id).first()
        if row:
            db.delete(row)
    run.status = "ROLLED_BACK"
    log_audit_event(db, actor=user.username if user else "api", role=user.role if user else "manager",
                    action="soar.rolled_back", resource_type="playbook_run", resource_id=run.id)
    db.commit()
    db.refresh(run)
    return _serialize_run(run)
