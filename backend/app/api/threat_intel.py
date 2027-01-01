"""Offline Threat Intelligence Feed, IOC Enrichment & Import/Export API (/api/v3/ti)."""
from __future__ import annotations

import csv
import io
import json
from datetime import datetime, timezone
from typing import List, Optional
from urllib.parse import urlparse

from fastapi import APIRouter, Depends, File, HTTPException, Query, UploadFile
from fastapi.responses import JSONResponse, PlainTextResponse
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.core.safety import assert_inert_mode, defang_url
from app.core.security import optional_auth
from app.db.database import get_db
from app.db.models import IocListRecord, ThreatIntelRecord, UserRecord
from app.engines.preprocess.url_parser import parse_url_details
from app.services.audit import log_audit_event

router = APIRouter(prefix="/api/v3/ti", tags=["Threat Intelligence (v3)"])


class TiEntryIn(BaseModel):
    ioc_value: str = Field(..., min_length=2, max_length=512)
    ioc_type: str = Field(default="domain", pattern="^(domain|url|ip|sha256|email)$")
    reputation: str = Field(default="suspicious", pattern="^(malicious|suspicious|benign|unknown)$")
    confidence: float = Field(default=0.75, ge=0.0, le=1.0)
    source: str = Field(default="SOC-Manual-Entry", max_length=128)
    tags: List[str] = Field(default_factory=list)
    description: str = Field(default="", max_length=1000)


class TiEnrichRequest(BaseModel):
    indicator: str = Field(..., min_length=2, max_length=512)


def _serialize(r: ThreatIntelRecord) -> dict:
    return {
        "id": r.id,
        "ioc_value": r.ioc_value,
        "ioc_type": r.ioc_type,
        "reputation": r.reputation,
        "confidence": round(float(r.confidence or 0.0), 3),
        "source": r.source,
        "tags": json.loads(r.tags_json or "[]"),
        "description": r.description or "",
        "hit_count": r.hit_count or 0,
        "first_seen": r.first_seen.isoformat(timespec="seconds") if r.first_seen else "",
        "last_seen": r.last_seen.isoformat(timespec="seconds") if r.last_seen else "",
    }


@router.get("")
def list_ti(
    ioc_type: Optional[str] = None,
    reputation: Optional[str] = None,
    q: Optional[str] = None,
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
):
    query = db.query(ThreatIntelRecord)
    if ioc_type:
        query = query.filter(ThreatIntelRecord.ioc_type == ioc_type)
    if reputation:
        query = query.filter(ThreatIntelRecord.reputation == reputation)
    if q:
        like = f"%{q.strip().lower()}%"
        query = query.filter((ThreatIntelRecord.ioc_value.ilike(like)) | (ThreatIntelRecord.description.ilike(like)))
    total = query.count()
    rows = query.order_by(ThreatIntelRecord.id.desc()).offset(offset).limit(limit).all()
    return {"total": total, "items": [_serialize(r) for r in rows]}


@router.post("")
def add_ti(
    req: TiEntryIn,
    user: Optional[UserRecord] = Depends(optional_auth),
    db: Session = Depends(get_db),
):
    val = req.ioc_value.strip().lower()
    now = datetime.now(timezone.utc)
    existing = db.query(ThreatIntelRecord).filter(
        ThreatIntelRecord.ioc_value == val,
        ThreatIntelRecord.ioc_type == req.ioc_type,
    ).first()
    if existing:
        existing.reputation = req.reputation
        existing.confidence = req.confidence
        existing.source = req.source
        existing.tags_json = json.dumps(req.tags)
        existing.description = req.description
        existing.last_seen = now
        rec = existing
    else:
        rec = ThreatIntelRecord(
            ioc_value=val,
            ioc_type=req.ioc_type,
            reputation=req.reputation,
            confidence=req.confidence,
            source=req.source,
            tags_json=json.dumps(req.tags),
            description=req.description,
            first_seen=now,
            last_seen=now,
        )
        db.add(rec)
    db.flush()
    log_audit_event(
        db,
        actor=user.username if user else "api",
        role=user.role if user else "analyst",
        action="ti.upsert",
        resource_type="threat_intel",
        resource_id=rec.id,
        detail={"ioc_value": val, "reputation": req.reputation},
    )
    db.commit()
    db.refresh(rec)
    return _serialize(rec)


@router.post("/enrich")
def enrich_indicator(req: TiEnrichRequest, db: Session = Depends(get_db)):
    """Strictly offline IOC enrichment against local TI feed, SOC lists, and lexical signals."""
    assert_inert_mode()
    raw = req.indicator.strip()
    val = raw.lower()
    candidates = {val}
    url_signals = None

    if val.startswith(("http://", "https://")) or "/" in val:
        p = parse_url_details(raw)
        url_signals = {
            "defanged_url": defang_url(p["final_url"]),
            "hostname": p["hostname"],
            "tld": p["tld"],
            "suspicious_tld": p["suspicious_tld"],
            "lookalike_brands": p.get("lookalike_brands", []),
            "is_punycode_or_homoglyph": p["is_punycode_or_homoglyph"],
            "entropy": p["entropy"],
            "shortener_detected": p["shortener_detected"],
        }
        if p["hostname"]:
            candidates.add(p["hostname"].lower())
    elif "@" in val:
        candidates.add(val.split("@", 1)[1].lower())

    matches = []
    now = datetime.now(timezone.utc)
    for row in db.query(ThreatIntelRecord).all():
        rv = row.ioc_value.lower()
        if any(c == rv or c.endswith("." + rv) for c in candidates):
            row.hit_count = (row.hit_count or 0) + 1
            row.last_seen = now
            matches.append(_serialize(row))

    soc_list_hits = [
        {"list_type": r.list_type, "ioc_type": r.ioc_type, "value": r.value, "note": r.note}
        for r in db.query(IocListRecord).all()
        if any(c == r.value.lower() or c.endswith("." + r.value.lower()) for c in candidates)
    ]
    db.commit()

    reputation = "unknown"
    confidence = 0.0
    if any(h["list_type"] == "blocklist" for h in soc_list_hits) or any(m["reputation"] == "malicious" for m in matches):
        reputation = "malicious"
        confidence = max([m["confidence"] for m in matches] + [0.95])
    elif any(m["reputation"] == "suspicious" for m in matches):
        reputation = "suspicious"
        confidence = max(m["confidence"] for m in matches)
    elif any(h["list_type"] == "allowlist" for h in soc_list_hits) or any(m["reputation"] == "benign" for m in matches):
        reputation = "benign"
        confidence = max([m["confidence"] for m in matches] + [0.90])
    elif url_signals and (url_signals["lookalike_brands"] or url_signals["suspicious_tld"] or url_signals["is_punycode_or_homoglyph"]):
        reputation = "suspicious"
        confidence = 0.72

    return {
        "indicator": raw,
        "defanged": defang_url(raw) if "://" in raw or "." in raw else raw,
        "offline_mode": True,
        "visited_live": False,
        "reputation": reputation,
        "confidence": round(confidence, 3),
        "ti_matches": matches,
        "soc_list_hits": soc_list_hits,
        "url_signals": url_signals,
    }


@router.post("/import")
async def import_ti_dataset(
    file: UploadFile = File(...),
    user: Optional[UserRecord] = Depends(optional_auth),
    db: Session = Depends(get_db),
):
    raw = await file.read()
    if len(raw) > 5 * 1024 * 1024:
        raise HTTPException(status_code=413, detail="TI dataset exceeds 5 MB limit.")
    fname = (file.filename or "").lower()
    records = []
    if fname.endswith(".json"):
        data = json.loads(raw.decode("utf-8", errors="replace"))
        records = data if isinstance(data, list) else data.get("items", [])
    else:
        reader = csv.DictReader(io.StringIO(raw.decode("utf-8", errors="replace")))
        records = list(reader)

    imported = 0
    for item in records:
        val = str(item.get("ioc_value") or item.get("value") or "").strip().lower()
        if not val:
            continue
        itype = str(item.get("ioc_type") or item.get("type") or "domain").strip().lower()
        if itype not in ("domain", "url", "ip", "sha256", "email"):
            itype = "domain"
        rep = str(item.get("reputation") or "suspicious").strip().lower()
        if rep not in ("malicious", "suspicious", "benign", "unknown"):
            rep = "suspicious"
        conf = float(item.get("confidence") or 0.75)
        src = str(item.get("source") or f"Import:{file.filename}")[:128]
        desc = str(item.get("description") or item.get("note") or "")[:500]
        exists = db.query(ThreatIntelRecord).filter(
            ThreatIntelRecord.ioc_value == val, ThreatIntelRecord.ioc_type == itype
        ).first()
        if not exists:
            db.add(ThreatIntelRecord(
                ioc_value=val, ioc_type=itype, reputation=rep,
                confidence=max(0.0, min(1.0, conf)), source=src, description=desc,
            ))
            imported += 1

    log_audit_event(
        db, actor=user.username if user else "api", role=user.role if user else "analyst",
        action="ti.import", resource_type="threat_intel", detail={"file": file.filename, "imported": imported},
    )
    db.commit()
    return {"imported": imported, "processed": len(records)}


@router.get("/export")
def export_ti_dataset(
    format: str = Query(default="json", pattern="^(json|csv)$"),
    db: Session = Depends(get_db),
):
    rows = [_serialize(r) for r in db.query(ThreatIntelRecord).order_by(ThreatIntelRecord.id.asc()).all()]
    if format == "csv":
        buf = io.StringIO()
        writer = csv.DictWriter(buf, fieldnames=["ioc_value", "ioc_type", "reputation", "confidence", "source", "description", "hit_count"])
        writer.writeheader()
        for r in rows:
            writer.writerow({k: r[k] for k in writer.fieldnames})
        return PlainTextResponse(content=buf.getvalue(), media_type="text/csv")
    return JSONResponse(content={"count": len(rows), "items": rows})


@router.delete("/{ioc_id}")
def delete_ti(
    ioc_id: int,
    user: Optional[UserRecord] = Depends(optional_auth),
    db: Session = Depends(get_db),
):
    rec = db.query(ThreatIntelRecord).filter(ThreatIntelRecord.id == ioc_id).first()
    if not rec:
        raise HTTPException(status_code=404, detail="Threat intel IOC not found.")
    db.delete(rec)
    log_audit_event(
        db, actor=user.username if user else "api", role=user.role if user else "analyst",
        action="ti.deleted", resource_type="threat_intel", resource_id=ioc_id,
    )
    db.commit()
    return {"deleted": ioc_id}
