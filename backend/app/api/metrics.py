"""Metrics & Dashboard Summary endpoints (real measured latency, honest split labels)."""
from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from typing import List

import numpy as np
from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from app.core.config import ARTIFACTS_DIR
from app.core.schemas import DashboardSummary
from app.db.database import get_db
from app.db.models import (
    AlertRecord,
    FeedbackRecord,
    IncidentRecord,
    LatencyRecord,
    LogEventRecord,
    MessageRecord,
    QrScanRecord,
)
from app.engines.phishing.ensemble import ensemble

router = APIRouter(prefix="/api", tags=["Metrics & Dashboard"])


def _latency_stats(db: Session) -> dict:
    rows = db.query(LatencyRecord).order_by(LatencyRecord.id.desc()).limit(200).all()
    vals = [float(r.latency_ms) for r in rows]
    if not vals:
        return {"count": 0, "p50_ms": 0.0, "p95_ms": 0.0, "avg_ms": 0.0, "samples_ms": []}
    arr = np.array(vals, dtype=np.float32)
    return {
        "count": len(vals),
        "p50_ms": round(float(np.percentile(arr, 50)), 2),
        "p95_ms": round(float(np.percentile(arr, 95)), 2),
        "avg_ms": round(float(np.mean(arr)), 2),
        "samples_ms": [round(v, 2) for v in vals[:30]],
    }


@router.get("/metrics")
def get_metrics(db: Session = Depends(get_db)):
    metrics_file = ARTIFACTS_DIR / "metrics.json"
    saved = json.loads(metrics_file.read_text(encoding="utf-8")) if metrics_file.exists() else {}

    lat = _latency_stats(db)
    pending_feedback = db.query(FeedbackRecord).filter(FeedbackRecord.used_for_retrain == False).count()  # noqa: E712

    return {
        "benchmark_label": saved.get("benchmark_label", "Internal Synthetic Benchmark (20% stratified holdout)"),
        "is_organizer_test_set": saved.get("is_organizer_test_set", False),
        "precision": saved.get("precision", 0.0),
        "recall": saved.get("recall", 0.0),
        "f1": saved.get("f1", 0.0),
        "fpr": saved.get("fpr", 0.0),
        "roc_auc": saved.get("roc_auc", 0.0),
        "confusion_matrix": saved.get("confusion_matrix", [[0, 0], [0, 0]]),
        "correlation_accuracy": saved.get("correlation_accuracy", 0.0),
        "correlation_scenarios_tested": saved.get("correlation_scenarios_tested", 0),
        "model_metrics": saved.get("models", {}),
        "latency": lat,
        "pending_feedback_count": pending_feedback,
        "active_models": ensemble.active_models_info(),
        "trained_at": saved.get("trained_at", ""),
    }


@router.get("/dashboard/summary", response_model=DashboardSummary)
def dashboard_summary(db: Session = Depends(get_db)):
    messages_scanned = db.query(MessageRecord).count()
    qrs_decoded = db.query(QrScanRecord).count()
    phishing_hits = db.query(MessageRecord).filter(MessageRecord.overall_probability >= 0.5).count()
    log_anomalies = db.query(LogEventRecord).filter(LogEventRecord.is_anomaly == True).count()  # noqa: E712
    open_incidents = db.query(IncidentRecord).filter(IncidentRecord.status == "OPEN").count()

    incs = db.query(IncidentRecord).all()
    consolidated_total = sum(i.consolidated_alert_count for i in incs)
    lat = _latency_stats(db)

    latest_alert_rows = db.query(AlertRecord).order_by(AlertRecord.id.desc()).limit(10).all()
    latest_alerts = [
        {
            "id": a.id,
            "alert_type": a.alert_type,
            "title": a.title,
            "severity": a.severity,
            "risk_score": a.risk_score,
            "explanation": a.explanation,
            "timestamp": a.timestamp,
            "entity": a.entity,
            "artifact_id": a.artifact_id,
        }
        for a in latest_alert_rows
    ]

    # Build a 6-bucket 24h trend chart strictly from real DB timestamps (zero synthetic data)
    now = datetime.now(timezone.utc).replace(tzinfo=None)
    all_msgs = db.query(MessageRecord).all()
    all_anoms = db.query(LogEventRecord).filter(LogEventRecord.is_anomaly == True).all()  # noqa: E712
    trend: List[dict] = []
    for bucket in range(5, -1, -1):
        window_end = now - timedelta(hours=bucket * 4)
        window_start = window_end - timedelta(hours=4)
        label = window_end.strftime("%H:00")
        b_msgs = sum(
            1 for m in all_msgs
            if (m.overall_probability or 0) >= 0.5 and m.created_at and window_start <= m.created_at < window_end
        )
        b_anom = sum(
            1 for l in all_anoms
            if l.created_at and window_start <= l.created_at < window_end
        )
        b_inc = sum(
            1 for i in incs
            if i.created_at and window_start <= i.created_at < window_end
        )
        trend.append({"label": label, "phishing": b_msgs, "anomalies": b_anom, "incidents": b_inc})

    return {
        "messages_scanned": messages_scanned,
        "qrs_decoded": qrs_decoded,
        "phishing_hits": phishing_hits,
        "log_anomalies": log_anomalies,
        "open_incidents": open_incidents,
        "consolidated_alerts_total": consolidated_total,
        "avg_latency_ms": lat["avg_ms"],
        "trend_24h": trend,
        "latest_alerts": latest_alerts,
        "active_models": ensemble.active_models_info(),
    }
