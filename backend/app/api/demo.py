"""One-click offline end-to-end demo flow for judges (FZ-1 must-show demo)."""
from __future__ import annotations

import json
import time
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from app.core.config import FIXTURES_DIR
from app.db.database import get_db
from app.db.models import LatencyRecord, LogEventRecord, MessageRecord, QrScanRecord, UrlRecord
from app.engines.anomaly.engine import analyze_log_events
from app.engines.correlation.engine import correlate_message_to_incident, incident_to_dict
from app.engines.phishing.ensemble import ensemble
from app.engines.preprocess.email_parser import parse_eml_bytes
from app.engines.preprocess.log_parser import parse_logs_csv
from app.engines.qr_engine import decode_qr_images, make_thumbnail_b64

router = APIRouter(prefix="/api/demo", tags=["Demo"])


@router.post("/run")
def run_full_demo(include_regional: bool = False, db: Session = Depends(get_db)):
    """Execute the complete offline FZ-1 Quishing-to-Incident demo in one click:
    1. Load phishing_quishing.eml fixture with locally-generated embedded QR code.
    2. Decode QR offline (never visits destination).
    3. Score with all 3 models (Binary URL MLP + 4-Class QR MLP + Message NLP).
    4. Ingest simulated auth logs (impossible travel + odd hour for the same user).
    5. Correlate into ONE unified incident consolidating 3 separate alerts.
    """
    eml_path = FIXTURES_DIR / ("phishing_hindi.eml" if include_regional else "phishing_quishing.eml")
    logs_path = FIXTURES_DIR / "auth_logs.csv"
    if not eml_path.exists() or not logs_path.exists():
        raise HTTPException(
            status_code=500,
            detail="Demo fixtures missing. Run `python fixtures/generate_fixtures.py` first.",
        )

    t_start = time.perf_counter()
    stage_timings = []

    # Step 1: Parse prepared .eml fixture
    t0 = time.perf_counter()
    parsed = parse_eml_bytes(eml_path.read_bytes())
    stage_timings.append({"stage": "Load .eml Fixture", "latency_ms": round((time.perf_counter() - t0) * 1000, 2)})

    # Step 2: Offline QR decode
    t1 = time.perf_counter()
    qr_all = []
    for img_name, img_bytes in parsed.get("images", []):
        hits = decode_qr_images(img_bytes, source_part=img_name)
        thumb = make_thumbnail_b64(img_bytes)
        for h in hits:
            h["filename"] = img_name
            h["thumb_b64"] = thumb
            qr_all.append(h)
    stage_timings.append({"stage": "Offline QR Decode", "latency_ms": round((time.perf_counter() - t1) * 1000, 2)})

    # Step 3: Score with all 3 models
    t2 = time.perf_counter()
    msg_text = f"{parsed['subject']}\n{parsed['body_text']}"
    m3_cls = ensemble.predict_model3_text(msg_text)
    url_items = []
    seen = set()
    for qr in qr_all:
        seen.add(qr["payload"].lower())
        url_items.append(ensemble.analyze_url(qr["payload"], from_qr=True))
    for u in parsed.get("urls", []):
        if u.lower() not in seen:
            seen.add(u.lower())
            url_items.append(ensemble.analyze_url(u, from_qr=False))

    primary_url = max(url_items, key=lambda x: x["phishing_probability"]) if url_items else None
    combined = ensemble.analyze_combined(
        url=primary_url["url"] if primary_url else None,
        text=msg_text,
        from_qr=len(qr_all) > 0,
    )
    stage_timings.append({"stage": "3-Model Detection", "latency_ms": round((time.perf_counter() - t2) * 1000, 2)})

    msg_ts = parsed.get("date") or datetime.now(timezone.utc).replace(tzinfo=None).isoformat(timespec="seconds")
    msg_rec = MessageRecord(
        subject=parsed["subject"],
        sender=parsed["sender"],
        recipient=parsed["recipient_email"],
        body_text=parsed["body_text"],
        language_hint=parsed["language_hint"],
        msg_timestamp=msg_ts,
        overall_probability=combined["probability"],
        overall_label=combined["label"],
        severity=combined["severity"],
        evidence_json=json.dumps(combined["evidence"]),
        model_breakdown_json=json.dumps(combined["model_breakdown"]),
        message_cls_json=json.dumps(m3_cls),
        raw_headers_json=json.dumps(parsed.get("headers", {})),
        latency_ms=round((time.perf_counter() - t_start) * 1000, 2),
    )
    db.add(msg_rec)
    db.flush()

    for u in url_items:
        db.add(UrlRecord(
            message_id=msg_rec.id,
            url=u["url"],
            final_url=u["final_url"],
            source=u["source"],
            phishing_probability=u["phishing_probability"],
            label=u["label"],
            severity=u["severity"],
            parsed_json=json.dumps(u["parsed"]),
            safety_json=json.dumps(u["safety"]),
            evidence_json=json.dumps(u["evidence"]),
            model_breakdown_json=json.dumps(u["model_breakdown"]),
            sandbox_json=json.dumps(u["sandbox_snapshot"] or {}),
        ))

    for qr in qr_all:
        cls = ensemble.analyze_url(qr["payload"], from_qr=True)
        db.add(QrScanRecord(
            message_id=msg_rec.id,
            filename=qr.get("filename", "demo_qr.png"),
            source_part=qr["source_part"],
            qr_index=qr["qr_index"],
            payload=qr["payload"],
            defanged_payload=qr["defanged_payload"],
            decoder=qr["decoder"],
            confidence=qr["confidence"],
            image_b64_thumb=qr.get("thumb_b64", ""),
            safety_json=json.dumps(qr["safety"]),
            classification_json=json.dumps({
                "probability": cls["phishing_probability"],
                "label": cls["label"],
                "severity": cls["severity"],
                "model_breakdown": cls["model_breakdown"],
            }),
            latency_ms=stage_timings[1]["latency_ms"],
        ))

    # Step 4: Ingest simulated auth logs
    t3 = time.perf_counter()
    log_events = parse_logs_csv(logs_path.read_bytes())
    analyzed_logs = analyze_log_events(log_events)
    anom_count = 0
    for row in analyzed_logs:
        existing = (
            db.query(LogEventRecord)
            .filter(
                LogEventRecord.user == row["user"],
                LogEventRecord.timestamp == row["timestamp"],
                LogEventRecord.src_ip == row["src_ip"],
            )
            .first()
        )
        if not existing:
            db.add(LogEventRecord(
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
            ))
        if row["is_anomaly"]:
            anom_count += 1
    db.flush()
    stage_timings.append({"stage": "Log Anomaly Scan", "latency_ms": round((time.perf_counter() - t3) * 1000, 2)})

    # Step 5: Correlate into ONE unified incident
    t4 = time.perf_counter()
    inc = correlate_message_to_incident(db, msg_rec.id, window_hours=72)
    stage_timings.append({"stage": "Correlate Incident", "latency_ms": round((time.perf_counter() - t4) * 1000, 2)})

    total_ms = round((time.perf_counter() - t_start) * 1000, 2)
    db.add(LatencyRecord(operation="demo_end_to_end", latency_ms=total_ms))
    db.commit()

    return {
        "status": "ok",
        "fixture_used": eml_path.name,
        "message_id": msg_rec.id,
        "qr_decoded_count": len(qr_all),
        "log_events_loaded": len(analyzed_logs),
        "anomalies_found": anom_count,
        "incident": incident_to_dict(inc),
        "stage_timings": stage_timings,
        "total_latency_ms": total_ms,
    }
