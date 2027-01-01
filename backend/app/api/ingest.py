"""Ingest endpoints: email (.eml or raw text) and standalone QR image decoding."""
from __future__ import annotations

import csv
import io
import json
import time
from datetime import datetime, timezone
from typing import List, Optional

from fastapi import APIRouter, Depends, File, Form, HTTPException, UploadFile
from sqlalchemy.orm import Session

from app.api.lists import check_ioc_match
from app.core.events import publish_event
from app.core.schemas import EmailIngestResponse, QrIngestResponse, StageTiming
from app.db.database import get_db
from app.db.models import LatencyRecord, MessageRecord, QrScanRecord, UrlRecord
from app.engines.phishing.ensemble import ensemble
from app.engines.preprocess.email_parser import parse_eml_bytes, parse_raw_text_message
from app.engines.qr_engine import decode_qr_images, make_thumbnail_b64

router = APIRouter(prefix="/api/ingest", tags=["Ingest"])


def _record_latency(db: Session, op: str, ms: float) -> None:
    db.add(LatencyRecord(operation=op, latency_ms=round(ms, 2)))


@router.post("/email", response_model=EmailIngestResponse)
async def ingest_email(
    file: Optional[UploadFile] = File(default=None),
    raw_text: Optional[str] = Form(default=None),
    subject: Optional[str] = Form(default=None),
    sender: Optional[str] = Form(default=None),
    recipient: Optional[str] = Form(default=None),
    db: Session = Depends(get_db),
):
    if file is None and not (raw_text and raw_text.strip()):
        raise HTTPException(status_code=400, detail="Provide either an .eml file upload or raw_text.")

    t_total_start = time.perf_counter()
    timings: List[StageTiming] = []

    # Stage 1: Ingest & MIME/text preprocess
    t0 = time.perf_counter()
    if file is not None:
        raw_bytes = await file.read()
        parsed = parse_eml_bytes(raw_bytes, fallback_recipient=recipient or "aarav.sharma@corp.local")
        if recipient:
            parsed["recipient_email"] = recipient.strip().lower()
            parsed["recipient"] = recipient.strip()
        if subject:
            parsed["subject"] = subject.strip()
    else:
        parsed = parse_raw_text_message(
            raw_text or "",
            subject=subject or "Pasted Suspicious Message",
            sender=sender or "alerts@external-verify.example",
            recipient=recipient or "aarav.sharma@corp.local",
        )
    timings.append(StageTiming(stage="Pre-process", latency_ms=round((time.perf_counter() - t0) * 1000, 2)))

    # Stage 2: Offline QR decoding from embedded/attached images
    t1 = time.perf_counter()
    qr_decoded_all = []
    qr_thumbs = {}
    for img_name, img_bytes in parsed.get("images", []):
        hits = decode_qr_images(img_bytes, source_part=img_name)
        thumb = make_thumbnail_b64(img_bytes)
        for h in hits:
            h["filename"] = img_name
            h["thumb_b64"] = thumb
            qr_decoded_all.append(h)
            qr_thumbs[h["payload"]] = thumb
    timings.append(StageTiming(stage="QR Decode", latency_ms=round((time.perf_counter() - t1) * 1000, 2)))

    # Stage 3: 3-Model Phishing / Quishing Detection
    t2 = time.perf_counter()
    msg_text = f"{parsed['subject']}\n{parsed['body_text']}".strip()
    m3_cls = ensemble.predict_model3_text(msg_text)

    url_items = []
    seen_urls = set()

    # Score QR-extracted URLs first (higher quishing priority)
    qr_api_results = []
    for qr in qr_decoded_all:
        payload = qr["payload"]
        u_res = ensemble.analyze_url(payload, from_qr=True)
        seen_urls.add(payload.lower())
        url_items.append(u_res)
        qr_api_results.append({
            "qr_index": qr["qr_index"],
            "payload": payload,
            "defanged_payload": qr["defanged_payload"],
            "decoder": qr["decoder"],
            "confidence": qr["confidence"],
            "source_part": qr["source_part"],
            "bounding_box": qr["bounding_box"],
            "safety": qr["safety"],
            "classification": {
                "probability": u_res["phishing_probability"],
                "label": u_res["label"],
                "severity": u_res["severity"],
                "model_breakdown": u_res["model_breakdown"],
            },
        })

    # Score body/HTML URLs
    for u in parsed.get("urls", []):
        if u.lower() in seen_urls:
            continue
        seen_urls.add(u.lower())
        url_items.append(ensemble.analyze_url(u, from_qr=False))

    # Aggregate message-level probability across all 3 models
    max_url_prob = max((u["phishing_probability"] for u in url_items), default=0.0)
    combined = ensemble.analyze_combined(
        url=(max(url_items, key=lambda u: u["phishing_probability"])["url"] if url_items else None),
        text=msg_text,
        from_qr=len(qr_decoded_all) > 0,
    )
    header_analysis = parsed.get("header_analysis") or {}
    spoof_score = float(header_analysis.get("spoofing_risk_score", 0.0))
    overall_prob = round(min(1.0, max(
        combined["probability"],
        0.65 * max_url_prob + 0.35 * m3_cls["probability"],
    ) + 0.20 * spoof_score), 4)
    overall_label = "phishing" if overall_prob >= 0.5 else "benign"
    severity = combined["severity"]
    if overall_prob >= 0.80:
        severity = "CRITICAL"
    elif overall_prob >= 0.60 and severity == "LOW":
        severity = "HIGH"
    for hf in header_analysis.get("findings", []):
        combined["evidence"].append({
            "source": "heuristic",
            "code": hf["code"],
            "label": hf["label"],
            "weight": 0.78,
            "detail": hf["detail"],
        })

    # IOC Allowlist / Blocklist check
    candidate_iocs = [parsed.get("sender_email", "")] + [
        (u.get("parsed") or {}).get("hostname", "") for u in url_items
    ]
    ioc_hit = check_ioc_match(db, candidate_iocs)
    if ioc_hit:
        if ioc_hit["list_type"] == "blocklist":
            overall_prob = max(overall_prob, 0.96)
            overall_label = "phishing"
            severity = "CRITICAL"
            combined["evidence"].insert(0, {
                "source": "heuristic",
                "code": "ioc_blocklist_hit",
                "label": f"Matched SOC Blocklist ({ioc_hit['value']})",
                "weight": 1.0,
                "detail": ioc_hit.get("note") or "Explicitly blocklisted IOC",
            })
        elif ioc_hit["list_type"] == "allowlist":
            overall_prob = min(overall_prob, 0.12)
            overall_label = "benign"
            severity = "LOW"
            combined["evidence"].insert(0, {
                "source": "heuristic",
                "code": "ioc_allowlist_hit",
                "label": f"Matched SOC Allowlist ({ioc_hit['value']})",
                "weight": 0.1,
                "detail": ioc_hit.get("note") or "Trusted internal/allowlisted IOC",
            })
    timings.append(StageTiming(stage="Detect (3 Models)", latency_ms=round((time.perf_counter() - t2) * 1000, 2)))

    # Stage 4: Persist records
    t3 = time.perf_counter()
    msg_ts = parsed.get("date") or datetime.now(timezone.utc).replace(tzinfo=None).isoformat(timespec="seconds")
    total_ms = round((time.perf_counter() - t_total_start) * 1000, 2)

    msg_rec = MessageRecord(
        subject=parsed["subject"],
        sender=parsed["sender"],
        recipient=parsed["recipient_email"],
        body_text=parsed["body_text"],
        language_hint=parsed["language_hint"],
        msg_timestamp=msg_ts,
        overall_probability=overall_prob,
        overall_label=overall_label,
        severity=severity,
        evidence_json=json.dumps(combined["evidence"]),
        model_breakdown_json=json.dumps(combined["model_breakdown"]),
        message_cls_json=json.dumps(m3_cls),
        raw_headers_json=json.dumps(parsed.get("headers", {})),
        latency_ms=total_ms,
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

    for qr, qr_api in zip(qr_decoded_all, qr_api_results):
        db.add(QrScanRecord(
            message_id=msg_rec.id,
            filename=qr.get("filename", "inline_qr.png"),
            source_part=qr["source_part"],
            qr_index=qr["qr_index"],
            payload=qr["payload"],
            defanged_payload=qr["defanged_payload"],
            decoder=qr["decoder"],
            confidence=qr["confidence"],
            image_b64_thumb=qr.get("thumb_b64", ""),
            safety_json=json.dumps(qr["safety"]),
            classification_json=json.dumps(qr_api["classification"]),
            latency_ms=timings[1].latency_ms,
        ))

    _record_latency(db, "ingest_email", total_ms)
    db.commit()
    db.refresh(msg_rec)
    timings.append(StageTiming(stage="Persist", latency_ms=round((time.perf_counter() - t3) * 1000, 2)))

    publish_event("threat_detected", {
        "kind": "email",
        "message_id": msg_rec.id,
        "subject": msg_rec.subject,
        "recipient": msg_rec.recipient,
        "label": overall_label,
        "severity": severity,
        "probability": overall_prob,
    })

    return {
        "message_id": msg_rec.id,
        "subject": msg_rec.subject,
        "sender": msg_rec.sender,
        "recipient": msg_rec.recipient,
        "timestamp": msg_rec.msg_timestamp,
        "body_preview": msg_rec.body_text[:1000],
        "language_hint": msg_rec.language_hint,
        "header_analysis": header_analysis,
        "extracted_urls": url_items,
        "qr_results": qr_api_results,
        "message_classification": m3_cls,
        "overall_probability": overall_prob,
        "overall_label": overall_label,
        "severity": severity,
        "evidence": combined["evidence"],
        "stage_timings": timings,
        "total_latency_ms": round((time.perf_counter() - t_total_start) * 1000, 2),
    }


@router.post("/qr", response_model=QrIngestResponse)
async def ingest_qr_image(
    file: UploadFile = File(...),
    db: Session = Depends(get_db),
):
    t_start = time.perf_counter()
    raw = await file.read()
    if not raw:
        raise HTTPException(status_code=400, detail="Empty image upload.")

    t0 = time.perf_counter()
    hits = decode_qr_images(raw, source_part=file.filename or "qr_upload.png")
    t_qr_ms = round((time.perf_counter() - t0) * 1000, 2)
    thumb = make_thumbnail_b64(raw)

    t1 = time.perf_counter()
    api_items = []
    first_scan_id = 0
    for h in hits:
        cls = ensemble.analyze_url(h["payload"], from_qr=True)
        rec = QrScanRecord(
            message_id=None,
            filename=file.filename or "qr_upload.png",
            source_part=h["source_part"],
            qr_index=h["qr_index"],
            payload=h["payload"],
            defanged_payload=h["defanged_payload"],
            decoder=h["decoder"],
            confidence=h["confidence"],
            image_b64_thumb=thumb,
            safety_json=json.dumps(h["safety"]),
            classification_json=json.dumps({
                "probability": cls["phishing_probability"],
                "label": cls["label"],
                "severity": cls["severity"],
                "evidence": cls["evidence"],
                "model_breakdown": cls["model_breakdown"],
                "sandbox_snapshot": cls["sandbox_snapshot"],
            }),
            latency_ms=t_qr_ms,
        )
        db.add(rec)
        db.flush()
        if first_scan_id == 0:
            first_scan_id = rec.id
        api_items.append({
            "qr_index": h["qr_index"],
            "payload": h["payload"],
            "defanged_payload": h["defanged_payload"],
            "decoder": h["decoder"],
            "confidence": h["confidence"],
            "source_part": h["source_part"],
            "bounding_box": h["bounding_box"],
            "safety": h["safety"],
            "classification": {
                "probability": cls["phishing_probability"],
                "label": cls["label"],
                "severity": cls["severity"],
                "evidence": cls["evidence"],
                "model_breakdown": cls["model_breakdown"],
                "sandbox_snapshot": cls["sandbox_snapshot"],
            },
        })
    t_det_ms = round((time.perf_counter() - t1) * 1000, 2)
    total_ms = round((time.perf_counter() - t_start) * 1000, 2)
    _record_latency(db, "ingest_qr", total_ms)
    db.commit()

    publish_event("threat_detected", {
        "kind": "qr",
        "scan_id": first_scan_id,
        "filename": file.filename or "qr_upload.png",
        "qr_count": len(api_items),
        "severity": max((x["classification"]["severity"] for x in api_items), default="LOW"),
    })

    return {
        "scan_id": first_scan_id,
        "filename": file.filename or "qr_upload.png",
        "qr_count": len(api_items),
        "qr_results": api_items,
        "stage_timings": [
            StageTiming(stage="QR Decode", latency_ms=t_qr_ms),
            StageTiming(stage="Detect (Models 1+2)", latency_ms=t_det_ms),
        ],
        "total_latency_ms": total_ms,
    }


@router.get("/messages")
def list_messages(db: Session = Depends(get_db)):
    msgs = db.query(MessageRecord).order_by(MessageRecord.id.desc()).limit(50).all()
    out = []
    for m in msgs:
        out.append({
            "id": m.id,
            "subject": m.subject,
            "sender": m.sender,
            "recipient": m.recipient,
            "timestamp": m.msg_timestamp,
            "body_preview": m.body_text[:600],
            "language_hint": m.language_hint,
            "overall_probability": m.overall_probability,
            "overall_label": m.overall_label,
            "severity": m.severity,
            "qr_count": len(m.qr_scans),
            "url_count": len(m.urls),
            "latency_ms": m.latency_ms,
            "evidence": json.loads(m.evidence_json or "[]"),
            "model_breakdown": json.loads(m.model_breakdown_json or "[]"),
            "urls": [
                {
                    "url": u.url,
                    "final_url": u.final_url,
                    "source": u.source,
                    "phishing_probability": u.phishing_probability,
                    "label": u.label,
                    "severity": u.severity,
                    "safety": json.loads(u.safety_json or "{}"),
                    "evidence": json.loads(u.evidence_json or "[]"),
                    "sandbox_snapshot": json.loads(u.sandbox_json or "{}"),
                }
                for u in m.urls
            ],
            "qr_scans": [
                {
                    "id": q.id,
                    "payload": q.payload,
                    "defanged_payload": q.defanged_payload,
                    "decoder": q.decoder,
                    "confidence": q.confidence,
                    "thumb_b64": q.image_b64_thumb,
                    "safety": json.loads(q.safety_json or "{}"),
                    "classification": json.loads(q.classification_json or "{}"),
                }
                for q in m.qr_scans
            ],
        })
    return out


@router.post("/batch")
async def ingest_batch(
    files: List[UploadFile] = File(...),
    db: Session = Depends(get_db),
):
    """Batch ingest CSV (columns: url, text, subject, recipient) or multiple .eml/.txt/image files."""
    if not files:
        raise HTTPException(status_code=400, detail="Upload at least one file.")

    t_start = time.perf_counter()
    results = []
    phishing_count = 0

    for f in files:
        fname = (f.filename or "item").lower()
        raw = await f.read()
        if not raw:
            continue

        if fname.endswith(".csv"):
            text_data = raw.decode("utf-8", errors="replace")
            reader = csv.DictReader(io.StringIO(text_data))
            for idx, row in enumerate(reader):
                u = (row.get("url") or "").strip()
                txt = (row.get("text") or row.get("message") or "").strip()
                subj = (row.get("subject") or f"Batch CSV Row #{idx + 1}").strip()
                rec_addr = (row.get("recipient") or "batch@corp.local").strip()
                if not u and not txt:
                    continue
                res = ensemble.analyze_combined(url=u or None, text=f"{subj}\n{txt}".strip(), from_qr=False)
                prob = res["probability"]
                sev = res["severity"]
                lbl = res["label"]
                ioc_hit = check_ioc_match(db, [u])
                if ioc_hit and ioc_hit["list_type"] == "blocklist":
                    prob, lbl, sev = max(prob, 0.96), "phishing", "CRITICAL"
                elif ioc_hit and ioc_hit["list_type"] == "allowlist":
                    prob, lbl, sev = min(prob, 0.12), "benign", "LOW"
                if lbl != "benign":
                    phishing_count += 1
                msg_rec = MessageRecord(
                    subject=subj,
                    sender=row.get("sender") or "batch@external.example",
                    recipient=rec_addr,
                    body_text=txt or u,
                    language_hint="en",
                    msg_timestamp=datetime.now(timezone.utc).replace(tzinfo=None).isoformat(timespec="seconds"),
                    overall_probability=prob,
                    overall_label=lbl,
                    severity=sev,
                    evidence_json=json.dumps(res["evidence"]),
                    model_breakdown_json=json.dumps(res["model_breakdown"]),
                    latency_ms=0.0,
                )
                db.add(msg_rec)
                db.flush()
                results.append({
                    "source": f"{f.filename}#row{idx + 1}",
                    "type": "csv_row",
                    "message_id": msg_rec.id,
                    "subject": subj,
                    "probability": prob,
                    "label": lbl,
                    "severity": sev,
                })
        elif fname.endswith((".png", ".jpg", ".jpeg", ".bmp", ".webp")):
            hits = decode_qr_images(raw, source_part=f.filename or "batch_qr.png")
            for h in hits:
                cls = ensemble.analyze_url(h["payload"], from_qr=True)
                if cls["label"] != "benign":
                    phishing_count += 1
                results.append({
                    "source": f.filename,
                    "type": "qr",
                    "payload": h["defanged_payload"],
                    "probability": cls["phishing_probability"],
                    "label": cls["label"],
                    "severity": cls["severity"],
                })
        else:
            parsed = parse_eml_bytes(raw) if fname.endswith(".eml") else parse_raw_text_message(raw.decode("utf-8", errors="replace"), subject=f.filename or "Batch Text")
            msg_text = f"{parsed['subject']}\n{parsed['body_text']}".strip()
            top_url = parsed["urls"][0] if parsed.get("urls") else None
            res = ensemble.analyze_combined(url=top_url, text=msg_text, from_qr=False)
            if res["label"] != "benign":
                phishing_count += 1
            msg_rec = MessageRecord(
                subject=parsed["subject"],
                sender=parsed["sender"],
                recipient=parsed["recipient_email"],
                body_text=parsed["body_text"],
                language_hint=parsed["language_hint"],
                msg_timestamp=datetime.now(timezone.utc).replace(tzinfo=None).isoformat(timespec="seconds"),
                overall_probability=res["probability"],
                overall_label=res["label"],
                severity=res["severity"],
                evidence_json=json.dumps(res["evidence"]),
                model_breakdown_json=json.dumps(res["model_breakdown"]),
                latency_ms=0.0,
            )
            db.add(msg_rec)
            db.flush()
            results.append({
                "source": f.filename,
                "type": "email",
                "message_id": msg_rec.id,
                "subject": parsed["subject"],
                "probability": res["probability"],
                "label": res["label"],
                "severity": res["severity"],
            })

    total_ms = round((time.perf_counter() - t_start) * 1000, 2)
    _record_latency(db, "ingest_batch", total_ms)
    db.commit()

    publish_event("batch_ingested", {
        "total": len(results),
        "phishing_count": phishing_count,
        "latency_ms": total_ms,
    })

    return {
        "total": len(results),
        "phishing_count": phishing_count,
        "benign_count": len(results) - phishing_count,
        "total_latency_ms": total_ms,
        "items": results,
    }
