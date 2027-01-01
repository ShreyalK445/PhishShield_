"""Analyst feedback loop & model retraining endpoints (bonus feature)."""
from __future__ import annotations

import json
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from app.core.config import ARTIFACTS_DIR
from app.core.schemas import FeedbackRequest, RetrainResponse
from app.db.database import get_db
from app.db.models import FeedbackRecord, MessageRecord, UrlRecord
from app.engines.phishing.ensemble import ensemble

router = APIRouter(prefix="/api/feedback", tags=["Feedback Loop"])


@router.post("")
def submit_feedback(req: FeedbackRequest, db: Session = Depends(get_db)):
    if req.verdict not in ("confirmed_phish", "false_positive", "confirmed_benign"):
        raise HTTPException(
            status_code=400,
            detail="verdict must be one of: confirmed_phish, false_positive, confirmed_benign",
        )

    text_sample = req.text_sample
    url_sample = req.url_sample

    # Auto-resolve text/url from artifact_id if omitted
    if req.artifact_id.startswith("msg:") and not text_sample:
        mid = req.artifact_id.split(":", 1)[1]
        if mid.isdigit():
            m = db.query(MessageRecord).filter(MessageRecord.id == int(mid)).first()
            if m:
                text_sample = f"{m.subject}\n{m.body_text}"
    elif req.artifact_id.startswith("url:") and not url_sample:
        uid = req.artifact_id.split(":", 1)[1]
        if uid.isdigit():
            u = db.query(UrlRecord).filter(UrlRecord.id == int(uid)).first()
            if u:
                url_sample = u.final_url

    rec = FeedbackRecord(
        artifact_id=req.artifact_id,
        artifact_type=req.artifact_type,
        verdict=req.verdict,
        text_sample=text_sample,
        url_sample=url_sample,
        analyst_note=req.analyst_note,
        used_for_retrain=False,
    )
    db.add(rec)
    db.commit()
    db.refresh(rec)

    pending = db.query(FeedbackRecord).filter(FeedbackRecord.used_for_retrain == False).count()  # noqa: E712
    return {
        "id": rec.id,
        "artifact_id": rec.artifact_id,
        "verdict": rec.verdict,
        "pending_retrain_count": pending,
        "created_at": rec.created_at.isoformat(timespec="seconds") if rec.created_at else "",
    }


@router.get("")
def list_feedback(db: Session = Depends(get_db)):
    rows = db.query(FeedbackRecord).order_by(FeedbackRecord.id.desc()).limit(100).all()
    pending = sum(1 for r in rows if not r.used_for_retrain)
    return {
        "pending_retrain_count": pending,
        "items": [
            {
                "id": r.id,
                "artifact_id": r.artifact_id,
                "artifact_type": r.artifact_type,
                "verdict": r.verdict,
                "analyst_note": r.analyst_note,
                "used_for_retrain": r.used_for_retrain,
                "created_at": r.created_at.isoformat(timespec="seconds") if r.created_at else "",
            }
            for r in rows
        ],
    }


@router.post("/retrain", response_model=RetrainResponse)
def retrain_with_feedback(db: Session = Depends(get_db)):
    from ml.train import train_all_models  # lazy import to keep startup fast

    metrics_path = ARTIFACTS_DIR / "metrics.json"
    before = json.loads(metrics_path.read_text(encoding="utf-8")) if metrics_path.exists() else {}

    pending_rows = db.query(FeedbackRecord).filter(FeedbackRecord.used_for_retrain == False).all()  # noqa: E712
    extra_urls = []
    extra_texts = []
    for r in pending_rows:
        label = 1 if r.verdict == "confirmed_phish" else 0
        if r.url_sample:
            extra_urls.append((r.url_sample, label))
        if r.text_sample:
            extra_texts.append((r.text_sample, label))

    after = train_all_models(extra_urls=extra_urls, extra_texts=extra_texts)

    for r in pending_rows:
        r.used_for_retrain = True
    db.commit()

    ensemble.reload()

    def _pick(d: dict, k: str) -> float:
        return round(float(d.get(k, 0.0)), 4)

    delta = {
        "precision": round(_pick(after, "precision") - _pick(before, "precision"), 4),
        "recall": round(_pick(after, "recall") - _pick(before, "recall"), 4),
        "f1": round(_pick(after, "f1") - _pick(before, "f1"), 4),
        "fpr": round(_pick(after, "fpr") - _pick(before, "fpr"), 4),
    }

    return {
        "status": "retrained",
        "samples_incorporated": len(pending_rows),
        "before_metrics": {
            "precision": _pick(before, "precision"),
            "recall": _pick(before, "recall"),
            "f1": _pick(before, "f1"),
            "fpr": _pick(before, "fpr"),
        },
        "after_metrics": {
            "precision": _pick(after, "precision"),
            "recall": _pick(after, "recall"),
            "f1": _pick(after, "f1"),
            "fpr": _pick(after, "fpr"),
        },
        "delta": delta,
        "retrained_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
    }
