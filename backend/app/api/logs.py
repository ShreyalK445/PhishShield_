"""Log ingestion and anomaly query endpoints."""
from __future__ import annotations

import json
import time
from typing import List, Optional

from fastapi import APIRouter, Depends, File, HTTPException, Request, UploadFile
from sqlalchemy.orm import Session

from app.core.schemas import LogEventIn, LogIngestResponse, StageTiming
from app.db.database import get_db
from app.db.models import LatencyRecord, LogEventRecord
from app.engines.anomaly.engine import analyze_log_events
from app.engines.preprocess.log_parser import parse_logs_csv, parse_logs_json

router = APIRouter(prefix="/api/logs", tags=["Logs & Anomalies"])


@router.post("/ingest", response_model=LogIngestResponse)
async def ingest_logs(
    request: Request,
    file: Optional[UploadFile] = File(default=None),
    db: Session = Depends(get_db),
):
    t_start = time.perf_counter()
    timings: List[StageTiming] = []

    t0 = time.perf_counter()
    events: List[LogEventIn] = []
    if file is not None:
        raw = await file.read()
        fname = (file.filename or "").lower()
        if fname.endswith(".json"):
            events = parse_logs_json(raw)
        else:
            events = parse_logs_csv(raw)
    else:
        content_type = request.headers.get("content-type", "")
        body = await request.body()
        if not body:
            raise HTTPException(status_code=400, detail="Upload a CSV/JSON file or send a JSON body.")
        if "json" in content_type or body.lstrip().startswith((b"{", b"[")):
            events = parse_logs_json(body)
        else:
            events = parse_logs_csv(body)

    if not events:
        raise HTTPException(status_code=400, detail="No valid log events found in payload.")
    timings.append(StageTiming(stage="Log Parse", latency_ms=round((time.perf_counter() - t0) * 1000, 2)))

    t1 = time.perf_counter()
    analyzed = analyze_log_events(events)
    timings.append(StageTiming(stage="Anomaly Engine", latency_ms=round((time.perf_counter() - t1) * 1000, 2)))

    # Clear duplicate identical rows (same user+timestamp+ip) on re-ingest
    affected_users = set()
    anomaly_count = 0
    saved_items = []
    for row in analyzed:
        existing = (
            db.query(LogEventRecord)
            .filter(
                LogEventRecord.user == row["user"],
                LogEventRecord.timestamp == row["timestamp"],
                LogEventRecord.src_ip == row["src_ip"],
            )
            .first()
        )
        if existing:
            rec = existing
            rec.is_anomaly = row["is_anomaly"]
            rec.anomaly_score = row["anomaly_score"]
            rec.severity = row["severity"]
            rec.reasons_json = json.dumps(row["reasons"])
            rec.rule_flags_json = json.dumps(row["rule_flags"])
            rec.travel_info_json = json.dumps(row["travel_info"] or {})
            rec.baseline_comparison_json = json.dumps(row["baseline_comparison"])
        else:
            rec = LogEventRecord(
                timestamp=row["timestamp"],
                user=row["user"],
                action=row["action"],
                status=row["status"],
                src_ip=row["src_ip"],
                country=row["country"],
                city=row["city"],
                lat=row["lat"],
                lon=row["lon"],
                device=row["device"],
                failure_streak=row["failure_streak"],
                is_anomaly=row["is_anomaly"],
                anomaly_score=row["anomaly_score"],
                severity=row["severity"],
                reasons_json=json.dumps(row["reasons"]),
                rule_flags_json=json.dumps(row["rule_flags"]),
                travel_info_json=json.dumps(row["travel_info"] or {}),
                baseline_comparison_json=json.dumps(row["baseline_comparison"]),
            )
            db.add(rec)
        db.flush()
        row["id"] = rec.id
        if row["is_anomaly"]:
            anomaly_count += 1
            affected_users.add(row["user"])
        saved_items.append(row)

    total_ms = round((time.perf_counter() - t_start) * 1000, 2)
    db.add(LatencyRecord(operation="logs_ingest", latency_ms=total_ms))
    db.commit()

    return {
        "total_events": len(saved_items),
        "anomaly_count": anomaly_count,
        "affected_users": sorted(affected_users),
        "events": saved_items,
        "stage_timings": timings,
        "total_latency_ms": total_ms,
    }


@router.get("")
def list_logs(anomalies_only: bool = False, limit: int = 200, db: Session = Depends(get_db)):
    q = db.query(LogEventRecord)
    if anomalies_only:
        q = q.filter(LogEventRecord.is_anomaly == True)  # noqa: E712
    rows = q.order_by(LogEventRecord.is_anomaly.desc(), LogEventRecord.timestamp.desc()).limit(limit).all()
    return [
        {
            "id": r.id,
            "timestamp": r.timestamp,
            "user": r.user,
            "action": r.action,
            "status": r.status,
            "src_ip": r.src_ip,
            "country": r.country,
            "city": r.city,
            "lat": r.lat,
            "lon": r.lon,
            "device": r.device,
            "failure_streak": r.failure_streak,
            "is_anomaly": r.is_anomaly,
            "anomaly_score": r.anomaly_score,
            "severity": r.severity,
            "reasons": json.loads(r.reasons_json or "[]"),
            "rule_flags": json.loads(r.rule_flags_json or "[]"),
            "travel_info": json.loads(r.travel_info_json or "{}") or None,
            "baseline_comparison": json.loads(r.baseline_comparison_json or "{}"),
        }
        for r in rows
    ]
