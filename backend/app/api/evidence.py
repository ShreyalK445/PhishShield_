"""Digital Forensics Evidence Vault with SHA-256 Integrity & Chain-of-Custody (/api/v3/evidence)."""
from __future__ import annotations

import hashlib
import json
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from fastapi import APIRouter, Depends, File, Form, HTTPException, UploadFile
from fastapi.responses import Response
from sqlalchemy.orm import Session

from app.core.config import DATA_DIR
from app.core.security import optional_auth
from app.db.database import get_db
from app.db.models import EvidenceCustodyRecord, EvidenceRecord, UserRecord
from app.services.audit import log_audit_event

router = APIRouter(prefix="/api/v3/evidence", tags=["Digital Forensics Vault (v3)"])

VAULT_DIR = DATA_DIR / "vault"
VAULT_DIR.mkdir(parents=True, exist_ok=True)
MAX_EVIDENCE_BYTES = 10 * 1024 * 1024


def _serialize(r: EvidenceRecord) -> dict:
    return {
        "id": r.id,
        "evidence_code": r.evidence_code,
        "case_id": r.case_id,
        "incident_id": r.incident_id,
        "title": r.title,
        "evidence_type": r.evidence_type,
        "filename": r.filename,
        "size_bytes": r.size_bytes,
        "sha256_hash": r.sha256_hash,
        "collected_by": r.collected_by,
        "collected_at": r.collected_at.isoformat(timespec="seconds") if r.collected_at else "",
        "metadata": json.loads(r.metadata_json or "{}"),
        "verified_ok": bool(r.verified_ok),
        "last_verified_at": r.last_verified_at.isoformat(timespec="seconds") if r.last_verified_at else "",
    }


def store_evidence_bytes(
    db: Session,
    *,
    title: str,
    raw: bytes,
    filename: str,
    evidence_type: str = "artifact",
    actor: str = "system",
    role: str = "system",
    case_id: Optional[int] = None,
    incident_id: Optional[int] = None,
    metadata: Optional[dict] = None,
) -> EvidenceRecord:
    sha = hashlib.sha256(raw).hexdigest()
    safe_name = f"{uuid.uuid4().hex}.bin"
    dest = VAULT_DIR / safe_name
    dest.write_bytes(raw)

    count = db.query(EvidenceRecord).count() + 1
    code = f"EVD-{datetime.now(timezone.utc).strftime('%Y%m')}-{count:04d}"
    rec = EvidenceRecord(
        evidence_code=code,
        case_id=case_id,
        incident_id=incident_id,
        title=title.strip()[:256],
        evidence_type=evidence_type,
        filename=Path(filename).name[:250],
        storage_path=str(dest),
        size_bytes=len(raw),
        sha256_hash=sha,
        collected_by=actor,
        metadata_json=json.dumps(metadata or {}),
        verified_ok=True,
        last_verified_at=datetime.now(timezone.utc),
    )
    db.add(rec)
    db.flush()
    db.add(EvidenceCustodyRecord(
        evidence_id=rec.id,
        actor=actor,
        action="COLLECTED",
        note=f"Stored safely in vault ({len(raw)} bytes, SHA-256: {sha[:16]}...)",
    ))
    log_audit_event(db, actor=actor, role=role, action="evidence.collected",
                    resource_type="evidence", resource_id=code, detail={"sha256": sha, "bytes": len(raw)})
    return rec


@router.get("")
def list_evidence(
    incident_id: Optional[int] = None,
    case_id: Optional[int] = None,
    db: Session = Depends(get_db),
):
    q = db.query(EvidenceRecord)
    if incident_id is not None:
        q = q.filter(EvidenceRecord.incident_id == incident_id)
    if case_id is not None:
        q = q.filter(EvidenceRecord.case_id == case_id)
    return [_serialize(r) for r in q.order_by(EvidenceRecord.id.desc()).all()]


@router.post("")
async def collect_evidence(
    title: str = Form(...),
    evidence_type: str = Form(default="artifact"),
    incident_id: Optional[int] = Form(default=None),
    case_id: Optional[int] = Form(default=None),
    text_content: Optional[str] = Form(default=None),
    file: Optional[UploadFile] = File(default=None),
    user: Optional[UserRecord] = Depends(optional_auth),
    db: Session = Depends(get_db),
):
    if file is not None:
        raw = await file.read()
        fname = file.filename or "artifact.bin"
    elif text_content is not None and text_content.strip():
        raw = text_content.encode("utf-8")
        fname = f"{title[:24].replace(' ', '_')}.txt"
    else:
        raise HTTPException(status_code=400, detail="Provide a file upload or text_content.")
    if len(raw) > MAX_EVIDENCE_BYTES:
        raise HTTPException(status_code=413, detail="Evidence file exceeds 10 MB limit.")

    actor = user.username if user else "soc_analyst"
    role = user.role if user else "analyst"
    rec = store_evidence_bytes(
        db,
        title=title,
        raw=raw,
        filename=fname,
        evidence_type=evidence_type,
        actor=actor,
        role=role,
        case_id=case_id,
        incident_id=incident_id,
        metadata={"content_type": file.content_type if file else "text/plain"},
    )
    db.commit()
    db.refresh(rec)
    return _serialize(rec)


@router.post("/{evidence_id}/verify")
def verify_evidence_integrity(
    evidence_id: int,
    user: Optional[UserRecord] = Depends(optional_auth),
    db: Session = Depends(get_db),
):
    rec = db.query(EvidenceRecord).filter(EvidenceRecord.id == evidence_id).first()
    if not rec:
        raise HTTPException(status_code=404, detail="Evidence item not found.")
    path = Path(rec.storage_path)
    actor = user.username if user else "soc_analyst"
    now = datetime.now(timezone.utc)

    if not path.exists():
        rec.verified_ok = False
        rec.last_verified_at = now
        db.add(EvidenceCustodyRecord(evidence_id=rec.id, actor=actor, action="INTEGRITY_FAILED", note="Vault file missing."))
        db.commit()
        return {"evidence_code": rec.evidence_code, "verified_ok": False, "reason": "Vault file missing."}

    actual_sha = hashlib.sha256(path.read_bytes()).hexdigest()
    ok = actual_sha == rec.sha256_hash
    rec.verified_ok = ok
    rec.last_verified_at = now
    db.add(EvidenceCustodyRecord(
        evidence_id=rec.id,
        actor=actor,
        action="VERIFIED" if ok else "INTEGRITY_FAILED",
        note=f"Expected {rec.sha256_hash[:16]}... | Actual {actual_sha[:16]}...",
    ))
    log_audit_event(db, actor=actor, role=user.role if user else "analyst", action="evidence.verified",
                    resource_type="evidence", resource_id=rec.evidence_code, status="success" if ok else "failed")
    db.commit()
    return {"evidence_code": rec.evidence_code, "verified_ok": ok, "expected_sha256": rec.sha256_hash, "actual_sha256": actual_sha}


@router.get("/{evidence_id}/custody")
def get_chain_of_custody(evidence_id: int, db: Session = Depends(get_db)):
    rec = db.query(EvidenceRecord).filter(EvidenceRecord.id == evidence_id).first()
    if not rec:
        raise HTTPException(status_code=404, detail="Evidence item not found.")
    rows = (
        db.query(EvidenceCustodyRecord)
        .filter(EvidenceCustodyRecord.evidence_id == evidence_id)
        .order_by(EvidenceCustodyRecord.id.asc())
        .all()
    )
    return {
        "evidence_code": rec.evidence_code,
        "sha256_hash": rec.sha256_hash,
        "events": [
            {"id": r.id, "actor": r.actor, "action": r.action, "note": r.note,
             "created_at": r.created_at.isoformat(timespec="seconds") if r.created_at else ""}
            for r in rows
        ],
    }


@router.get("/{evidence_id}/export")
def export_evidence(
    evidence_id: int,
    user: Optional[UserRecord] = Depends(optional_auth),
    db: Session = Depends(get_db),
):
    rec = db.query(EvidenceRecord).filter(EvidenceRecord.id == evidence_id).first()
    if not rec:
        raise HTTPException(status_code=404, detail="Evidence item not found.")
    path = Path(rec.storage_path)
    if not path.exists():
        raise HTTPException(status_code=404, detail="Evidence file missing from vault.")
    actor = user.username if user else "soc_analyst"
    db.add(EvidenceCustodyRecord(evidence_id=rec.id, actor=actor, action="EXPORTED", note="Downloaded via Evidence Vault API."))
    log_audit_event(db, actor=actor, role=user.role if user else "analyst", action="evidence.exported",
                    resource_type="evidence", resource_id=rec.evidence_code)
    db.commit()
    return Response(
        content=path.read_bytes(),
        media_type="application/octet-stream",
        headers={"Content-Disposition": f'attachment; filename="{rec.evidence_code}_{rec.filename}"'},
    )
