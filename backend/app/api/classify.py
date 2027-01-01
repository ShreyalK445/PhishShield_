"""Direct URL & message text classification endpoint."""
from __future__ import annotations

import time
from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from app.core.schemas import ClassifyRequest, ClassifyResponse
from app.db.database import get_db
from app.db.models import LatencyRecord
from app.engines.phishing.counterfactual import explain_counterfactuals
from app.engines.phishing.ensemble import ensemble

router = APIRouter(prefix="/api", tags=["Classify"])


@router.post("/classify", response_model=ClassifyResponse)
def classify_artifact(req: ClassifyRequest, db: Session = Depends(get_db)):
    if not req.url and not req.text:
        raise HTTPException(status_code=400, detail="Provide at least one of 'url' or 'text'.")
    t0 = time.perf_counter()
    res = ensemble.analyze_combined(url=req.url, text=req.text, from_qr=req.from_qr)
    ms = round((time.perf_counter() - t0) * 1000, 2)
    db.add(LatencyRecord(operation="classify", latency_ms=ms))
    db.commit()
    res["latency_ms"] = ms
    return res


@router.post("/classify/explain")
def explain_classification(req: ClassifyRequest):
    if not req.url and not req.text:
        raise HTTPException(status_code=400, detail="Provide at least one of 'url' or 'text'.")
    return explain_counterfactuals(url=req.url, text=req.text, from_qr=req.from_qr)
