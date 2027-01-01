"""Entity + Time Correlation Engine.

Consolidates 3 independent detection streams into ONE unified SOC Incident:
  1. Message NLP alert (Model 3)
  2. QR / Malicious URL alert (Model 1 + Model 2 + offline QR decode)
  3. Login anomaly alert(s) (Isolation Forest + impossible-travel/off-hour rules)
"""
from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional

from sqlalchemy.orm import Session

from app.core.config import CORRELATION_WINDOW_HOURS
from app.db.models import AlertRecord, IncidentRecord, LogEventRecord, MessageRecord
from app.engines.anomaly.engine import parse_timestamp


def _safe_json(text: Optional[str], fallback: Any):
    if not text:
        return fallback
    try:
        return json.loads(text)
    except Exception:
        return fallback


def _risk_to_severity(score: float) -> str:
    if score >= 0.80:
        return "CRITICAL"
    if score >= 0.60:
        return "HIGH"
    if score >= 0.35:
        return "MEDIUM"
    return "LOW"


def correlate_message_to_incident(
    db: Session,
    message_id: int,
    window_hours: int = CORRELATION_WINDOW_HOURS,
) -> IncidentRecord:
    """Correlate a scanned message (+ QR/URLs) with anomalous logins for the same user."""
    msg: Optional[MessageRecord] = db.query(MessageRecord).filter(MessageRecord.id == message_id).first()
    if msg is None:
        raise ValueError(f"Message {message_id} not found")

    entity = (msg.recipient or "").strip().lower()
    msg_dt = parse_timestamp(msg.msg_timestamp) or msg.created_at or datetime.now(timezone.utc)
    if msg_dt.tzinfo is not None:
        msg_dt_cmp = msg_dt.replace(tzinfo=None)
    else:
        msg_dt_cmp = msg_dt

    # Find matching anomalous log events for the same entity within window_hours
    candidate_logs = (
        db.query(LogEventRecord)
        .filter(LogEventRecord.user == entity, LogEventRecord.is_anomaly == True)  # noqa: E712
        .order_by(LogEventRecord.timestamp.asc())
        .all()
    )

    matched_logs: List[LogEventRecord] = []
    for log in candidate_logs:
        ldt = parse_timestamp(log.timestamp)
        if ldt is None:
            matched_logs.append(log)
            continue
        ldt_cmp = ldt.replace(tzinfo=None) if ldt.tzinfo is not None else ldt
        delta_h = (ldt_cmp - msg_dt_cmp).total_seconds() / 3600.0
        # Allow slightly earlier clock skew (-2h) up to +window_hours
        if -2.0 <= delta_h <= float(window_hours):
            matched_logs.append(log)

    # Gather message evidence, URLs, QR scans, and model breakdowns
    msg_evidence = _safe_json(msg.evidence_json, [])
    msg_models = _safe_json(msg.model_breakdown_json, [])
    msg_cls = _safe_json(msg.message_cls_json, {})

    qr_scans = list(msg.qr_scans)
    url_records = list(msg.urls)
    has_qr = len(qr_scans) > 0
    best_url = max(url_records, key=lambda u: u.phishing_probability, default=None)
    best_url_prob = best_url.phishing_probability if best_url else 0.0
    best_log = max(matched_logs, key=lambda l: l.anomaly_score, default=None)
    best_log_score = best_log.anomaly_score if best_log else 0.0
    nlp_prob = float(msg_cls.get("probability", msg.overall_probability)) if msg_cls else msg.overall_probability

    # Weighted risk aggregation
    risk = (
        0.28 * nlp_prob
        + 0.34 * max(best_url_prob, msg.overall_probability)
        + 0.28 * best_log_score
        + (0.10 if has_qr and (best_url_prob >= 0.5 or msg.overall_probability >= 0.5) else 0.0)
    )
    if best_log and matched_logs and (msg.overall_probability >= 0.5 or best_url_prob >= 0.5):
        risk = max(risk, 0.84)  # confirmed multi-stage quishing-to-account-anomaly
    risk_score = round(min(0.99, max(0.0, risk)), 4)
    severity = _risk_to_severity(risk_score)

    # Remove any previous incident for this message to keep demo/re-correlate idempotent
    existing = db.query(IncidentRecord).filter(IncidentRecord.message_id == msg.id).first()
    if existing:
        db.delete(existing)
        db.flush()

    # Build the 3 raw child alerts ("3 alerts -> 1 incident")
    raw_alerts: List[AlertRecord] = []

    # Alert 1: Message NLP Alert
    raw_alerts.append(AlertRecord(
        alert_type="message_nlp",
        title=f"Suspicious Message Detected ({msg.subject[:60]})",
        entity=entity,
        severity=_risk_to_severity(nlp_prob),
        risk_score=round(nlp_prob, 4),
        explanation=(
            f"Model 3 (Message NLP) scored '{msg.subject}' at {nlp_prob*100:.1f}% spam/phishing risk."
            + (f" Language hint: {msg.language_hint.upper()}." if msg.language_hint != "en" else "")
        ),
        timestamp=msg_dt_cmp.isoformat(timespec="seconds"),
        artifact_id=f"msg:{msg.id}",
    ))

    # Alert 2: QR / URL Threat Alert
    if has_qr and qr_scans:
        qr = qr_scans[0]
        raw_alerts.append(AlertRecord(
            alert_type="qr_url_threat",
            title="Malicious QR Destination (Quishing — INERT)",
            entity=entity,
            severity=_risk_to_severity(max(best_url_prob, msg.overall_probability)),
            risk_score=round(max(best_url_prob, msg.overall_probability), 4),
            explanation=(
                f"Offline QR decode ({qr.decoder}) extracted inert URL {qr.defanged_payload}. "
                f"Models 1 & 2 scored destination at {max(best_url_prob, msg.overall_probability)*100:.1f}% risk."
            ),
            timestamp=(msg_dt_cmp + timedelta(seconds=12)).isoformat(timespec="seconds"),
            artifact_id=f"qr:{qr.id}",
        ))
    elif best_url:
        safety_obj = _safe_json(best_url.safety_json, {})
        raw_alerts.append(AlertRecord(
            alert_type="qr_url_threat",
            title="Suspicious Embedded URL Detected (INERT)",
            entity=entity,
            severity=best_url.severity,
            risk_score=round(best_url.phishing_probability, 4),
            explanation=(
                f"URL {safety_obj.get('defanged_url', best_url.url)} classified as '{best_url.label}' "
                f"({best_url.phishing_probability*100:.1f}% risk) by Models 1 & 2."
            ),
            timestamp=(msg_dt_cmp + timedelta(seconds=10)).isoformat(timespec="seconds"),
            artifact_id=f"url:{best_url.id}",
        ))

    # Alert 3: Login Anomaly Alert
    if best_log:
        reasons = _safe_json(best_log.reasons_json, [])
        raw_alerts.append(AlertRecord(
            alert_type="log_anomaly",
            title=f"Anomalous Login Activity ({best_log.city}, {best_log.country})",
            entity=entity,
            severity=best_log.severity,
            risk_score=round(best_log.anomaly_score, 4),
            explanation="; ".join(reasons[:2]) or f"Isolation Forest anomaly score {best_log.anomaly_score:.2f}",
            timestamp=best_log.timestamp,
            artifact_id=f"log:{best_log.id}",
        ))

    # Build chronological vertical timeline
    timeline: List[Dict[str, Any]] = [
        {
            "order": 1,
            "timestamp": msg_dt_cmp.isoformat(timespec="seconds"),
            "stage": "EMAIL_RECEIVED",
            "title": "Suspicious message received",
            "description": f"From '{msg.sender}' to '{entity}' — Subject: \"{msg.subject}\"",
            "severity": _risk_to_severity(nlp_prob),
            "source_engine": "Pre-process + Model 3 (NLP)",
            "artifact_ref": f"msg:{msg.id}",
        }
    ]
    step = 2
    if has_qr:
        qr = qr_scans[0]
        timeline.append({
            "order": step,
            "timestamp": (msg_dt_cmp + timedelta(seconds=5)).isoformat(timespec="seconds"),
            "stage": "QR_DECODED",
            "title": "QR code decoded offline (INERT — not visited)",
            "description": f"Payload extracted via {qr.decoder} (conf {qr.confidence:.2f}): {qr.defanged_payload}",
            "severity": "HIGH" if max(best_url_prob, msg.overall_probability) >= 0.5 else "MEDIUM",
            "source_engine": "QR Engine (OpenCV/pyzbar)",
            "artifact_ref": f"qr:{qr.id}",
        })
        step += 1

    if best_url:
        safety_obj = _safe_json(best_url.safety_json, {})
        chain_note = ""
        if safety_obj.get("resolved_via_fixture"):
            chain_note = f" | Local redirect map resolved → {safety_obj.get('defanged_url')}"
        timeline.append({
            "order": step,
            "timestamp": (msg_dt_cmp + timedelta(seconds=12)).isoformat(timespec="seconds"),
            "stage": "DESTINATION_SCORED",
            "title": f"Destination scored {best_url.phishing_probability*100:.1f}% ({best_url.label})",
            "description": f"Evaluated by Model 1 (Binary URL MLP) + Model 2 (4-Class QR MLP){chain_note}",
            "severity": best_url.severity,
            "source_engine": "Model 1 + Model 2 Ensemble",
            "artifact_ref": f"url:{best_url.id}",
        })
        step += 1

    if matched_logs:
        timeline.append({
            "order": step,
            "timestamp": (msg_dt_cmp + timedelta(minutes=22)).isoformat(timespec="seconds"),
            "stage": "CREDENTIAL_ENTRY_SIMULATED",
            "title": "Credential exposure window (simulated)",
            "description": f"User '{entity}' fell within the {window_hours}h post-quishing compromise window.",
            "severity": "MEDIUM",
            "source_engine": "Correlation Engine",
            "artifact_ref": None,
        })
        step += 1
        for log in matched_logs[:3]:
            reasons = _safe_json(log.reasons_json, [])
            timeline.append({
                "order": step,
                "timestamp": log.timestamp,
                "stage": "ANOMALOUS_LOGIN",
                "title": f"Anomalous login from {log.city}, {log.country} ({log.src_ip})",
                "description": "; ".join(reasons) if reasons else "Flagged by Isolation Forest",
                "severity": log.severity,
                "source_engine": "Anomaly Engine (IForest + Rules)",
                "artifact_ref": f"log:{log.id}",
            })
            step += 1

    timeline.append({
        "order": step,
        "timestamp": datetime.now(timezone.utc).replace(tzinfo=None).isoformat(timespec="seconds"),
        "stage": "INCIDENT_OPENED",
        "title": f"Unified incident opened ({len(raw_alerts)} alerts → 1 incident)",
        "description": f"Correlated by entity '{entity}' within {window_hours}h window. Combined risk: {risk_score*100:.1f}% ({severity}).",
        "severity": severity,
        "source_engine": "Correlation Engine",
        "artifact_ref": None,
    })

    # Plain-English SOC analyst narrative
    if has_qr and matched_logs and best_log:
        reasons_str = ", ".join(_safe_json(best_log.reasons_json, [])[:2])
        narrative = (
            f"PhishShield correlated {len(raw_alerts)} separate detections for {entity} into a single {severity} "
            f"quishing-to-account-takeover incident. A suspicious email (\"{msg.subject}\") contained an embedded QR code "
            f"that was decoded completely offline without visiting the live destination. Models 1, 2, and 3 flagged the "
            f"message and destination at {risk_score*100:.1f}% combined risk. Within {window_hours} hours, the same user "
            f"recorded anomalous authentication activity from {best_log.city}, {best_log.country} ({reasons_str}). "
            f"Recommended action: revoke active sessions, force password/MFA reset, and block sender/domain in mail gateway."
        )
    elif matched_logs and best_log:
        narrative = (
            f"PhishShield consolidated {len(raw_alerts)} alerts for {entity} into one {severity} incident. "
            f"A suspicious message (\"{msg.subject}\") preceded anomalous login activity from "
            f"{best_log.city}, {best_log.country} within the {window_hours}h correlation window."
        )
    else:
        narrative = (
            f"PhishShield opened a {severity} threat incident for {entity} based on message and destination analysis "
            f"(\"{msg.subject}\", risk {risk_score*100:.1f}%). No post-delivery login anomalies matched within {window_hours}h."
        )

    code = f"FZ-INC-{datetime.now(timezone.utc).strftime('%Y%m%d')}-{msg.id:04d}"
    title = (
        f"Quishing-to-Account-Anomaly · {entity}"
        if (has_qr and matched_logs)
        else (f"Quishing Attempt · {entity}" if has_qr else f"Phishing Threat · {entity}")
    )

    safety_payload = _safe_json(best_url.safety_json, {}) if best_url else {
        "inert": True,
        "visited_live": False,
        "badge": "INERT — not visited",
        "defanged_url": "",
        "shortener_detected": False,
        "redirect_chain": [],
        "resolved_via_fixture": False,
    }

    incident = IncidentRecord(
        incident_code=code,
        message_id=msg.id,
        title=title,
        entity=entity,
        severity=severity,
        risk_score=risk_score,
        status="OPEN",
        consolidated_alert_count=len(raw_alerts),
        summary_narrative=narrative,
        timeline_json=json.dumps(timeline),
        evidence_json=json.dumps(msg_evidence),
        model_breakdown_json=json.dumps(msg_models),
        safety_json=json.dumps(safety_payload),
    )
    db.add(incident)
    db.flush()

    for alert in raw_alerts:
        alert.incident_id = incident.id
        db.add(alert)

    db.commit()
    db.refresh(incident)
    return incident


def incident_to_dict(incident: IncidentRecord) -> Dict[str, Any]:
    return {
        "id": incident.id,
        "incident_code": incident.incident_code,
        "title": incident.title,
        "entity": incident.entity,
        "severity": incident.severity,
        "risk_score": incident.risk_score,
        "status": incident.status,
        "consolidated_alert_count": incident.consolidated_alert_count,
        "summary_narrative": incident.summary_narrative,
        "created_at": incident.created_at.isoformat(timespec="seconds") if incident.created_at else "",
        "updated_at": incident.updated_at.isoformat(timespec="seconds") if incident.updated_at else "",
        "message_id": incident.message_id,
        "timeline": _safe_json(incident.timeline_json, []),
        "child_alerts": [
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
            for a in incident.alerts
        ],
        "evidence": _safe_json(incident.evidence_json, []),
        "model_breakdown": _safe_json(incident.model_breakdown_json, []),
        "safety": _safe_json(incident.safety_json, None),
    }
