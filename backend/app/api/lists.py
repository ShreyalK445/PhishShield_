"""Allowlist & Blocklist IOC Management API."""
from __future__ import annotations

from typing import Optional
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.db.database import get_db
from app.db.models import IocListRecord

router = APIRouter(prefix="/api/lists", tags=["IOC Lists"])


class IocEntryIn(BaseModel):
    list_type: str = Field(..., pattern="^(allowlist|blocklist)$")
    ioc_type: str = Field(default="domain", pattern="^(domain|email|ip)$")
    value: str = Field(..., min_length=2, max_length=256)
    note: Optional[str] = ""


def _serialize(r: IocListRecord) -> dict:
    return {
        "id": r.id,
        "list_type": r.list_type,
        "ioc_type": r.ioc_type,
        "value": r.value,
        "note": r.note or "",
        "created_at": r.created_at.isoformat(timespec="seconds") if r.created_at else "",
    }


def check_ioc_match(db: Session, values: list[str]) -> Optional[dict]:
    """Check a list of candidate domains/emails/IPs against blocklist then allowlist."""
    cleaned = [v.strip().lower() for v in values if v and v.strip()]
    if not cleaned:
        return None
    rows = db.query(IocListRecord).all()
    for list_type in ("blocklist", "allowlist"):
        for r in rows:
            if r.list_type != list_type:
                continue
            val = r.value.strip().lower()
            for c in cleaned:
                if c == val or c.endswith("." + val) or (r.ioc_type == "domain" and val in c):
                    return _serialize(r)
    return None


@router.get("")
def get_ioc_lists(db: Session = Depends(get_db)):
    rows = db.query(IocListRecord).order_by(IocListRecord.id.desc()).all()
    return [_serialize(r) for r in rows]


@router.post("")
def add_ioc_entry(req: IocEntryIn, db: Session = Depends(get_db)):
    val = req.value.strip().lower()
    existing = (
        db.query(IocListRecord)
        .filter(IocListRecord.list_type == req.list_type, IocListRecord.value == val)
        .first()
    )
    if existing:
        raise HTTPException(status_code=409, detail=f"'{val}' is already in {req.list_type}.")
    rec = IocListRecord(
        list_type=req.list_type,
        ioc_type=req.ioc_type,
        value=val,
        note=(req.note or "").strip(),
    )
    db.add(rec)
    db.commit()
    db.refresh(rec)
    return _serialize(rec)


@router.delete("/{item_id}")
def delete_ioc_entry(item_id: int, db: Session = Depends(get_db)):
    rec = db.query(IocListRecord).filter(IocListRecord.id == item_id).first()
    if not rec:
        raise HTTPException(status_code=404, detail="IOC entry not found.")
    db.delete(rec)
    db.commit()
    return {"deleted": item_id}
