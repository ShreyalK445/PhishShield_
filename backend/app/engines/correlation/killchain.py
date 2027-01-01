"""Kill-Chain Graph, Campaign Blast-Radius, Autonomous SOAR & STIX 2.1 Exporter."""
from __future__ import annotations

import json
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List
from urllib.parse import urlparse

from sqlalchemy.orm import Session

from app.core.safety import defang_url
from app.db.models import (
    IncidentNoteRecord,
    IncidentRecord,
    IocListRecord,
    LogEventRecord,
    MessageRecord,
    QrScanRecord,
    UrlRecord,
)


def _stix_id(obj_type: str) -> str:
    return f"{obj_type}--{uuid.uuid4()}"


def _extract_campaign_iocs(db: Session, inc: IncidentRecord) -> Dict[str, Any]:
    domains: List[str] = []
    urls: List[str] = []
    senders: List[str] = []
    msg = db.query(MessageRecord).filter(MessageRecord.id == inc.message_id).first() if inc.message_id else None
    if msg:
        if msg.sender:
            senders.append(msg.sender)
        for u in msg.urls:
            urls.append(u.final_url)
            host = (urlparse(u.final_url).hostname or "").lower()
            if host and host not in domains:
                domains.append(host)
    return {"msg": msg, "domains": domains, "urls": urls, "senders": senders}


def build_killchain_graph(db: Session, inc: IncidentRecord) -> Dict[str, Any]:
    """Build an interactive node-link kill-chain graph for an incident."""
    nodes: List[Dict[str, Any]] = []
    edges: List[Dict[str, Any]] = []
    iocs = _extract_campaign_iocs(db, inc)
    msg: MessageRecord | None = iocs["msg"]

    inc_node_id = f"inc_{inc.id}"
    entity_node_id = f"user_{inc.entity}"

    if msg:
        sender_id = f"sender_{msg.id}"
        msg_id = f"msg_{msg.id}"
        nodes.append({
            "id": sender_id,
            "kind": "sender",
            "label": msg.sender[:32],
            "severity": msg.severity,
            "detail": {"sender": msg.sender, "subject": msg.subject},
        })
        nodes.append({
            "id": msg_id,
            "kind": "message",
            "label": (msg.subject or "Message")[:30],
            "severity": msg.severity,
            "detail": {
                "message_id": msg.id,
                "language": msg.language_hint,
                "probability": msg.overall_probability,
                "timestamp": msg.msg_timestamp,
            },
        })
        edges.append({"source": sender_id, "target": msg_id, "label": "delivered"})

        for q in msg.qr_scans[:3]:
            qid = f"qr_{q.id}"
            nodes.append({
                "id": qid,
                "kind": "qr",
                "label": f"QR #{q.qr_index + 1} ({q.decoder})",
                "severity": "HIGH",
                "detail": {"payload": q.defanged_payload, "decoder": q.decoder, "confidence": q.confidence},
            })
            edges.append({"source": msg_id, "target": qid, "label": "embedded_qr"})

        for u in msg.urls[:4]:
            uid = f"url_{u.id}"
            nodes.append({
                "id": uid,
                "kind": "url",
                "label": (urlparse(u.final_url).hostname or u.final_url)[:28],
                "severity": u.severity,
                "detail": {"defanged_url": defang_url(u.final_url), "source": u.source, "probability": u.phishing_probability},
            })
            edges.append({"source": msg_id, "target": uid, "label": u.source})
            edges.append({"source": uid, "target": entity_node_id, "label": "targeted"})

        if not msg.urls:
            edges.append({"source": msg_id, "target": entity_node_id, "label": "targeted"})

    nodes.append({
        "id": entity_node_id,
        "kind": "entity",
        "label": inc.entity or "Target User",
        "severity": inc.severity,
        "detail": {"entity": inc.entity, "status": inc.status},
    })

    # Anomalous logins for entity
    anoms = (
        db.query(LogEventRecord)
        .filter(LogEventRecord.user == inc.entity, LogEventRecord.is_anomaly == True)  # noqa: E712
        .order_by(LogEventRecord.id.desc())
        .limit(3)
        .all()
    )
    for a in anoms:
        aid = f"anom_{a.id}"
        travel = json.loads(a.travel_info_json or "{}")
        nodes.append({
            "id": aid,
            "kind": "anomaly",
            "label": f"{a.city or a.country} ({a.src_ip})",
            "severity": a.severity,
            "detail": {
                "timestamp": a.timestamp,
                "ip": a.src_ip,
                "device": a.device,
                "anomaly_score": a.anomaly_score,
                "travel": travel,
                "reasons": json.loads(a.reasons_json or "[]"),
            },
        })
        edges.append({"source": entity_node_id, "target": aid, "label": "anomalous_login"})
        edges.append({"source": aid, "target": inc_node_id, "label": "correlated"})

    if not anoms:
        edges.append({"source": entity_node_id, "target": inc_node_id, "label": "escalated"})

    nodes.append({
        "id": inc_node_id,
        "kind": "incident",
        "label": inc.incident_code,
        "severity": inc.severity,
        "detail": {
            "incident_code": inc.incident_code,
            "risk_score": inc.risk_score,
            "status": inc.status,
            "alerts": inc.consolidated_alert_count,
        },
    })

    return {"incident_id": inc.id, "incident_code": inc.incident_code, "nodes": nodes, "edges": edges}


def compute_blast_radius(db: Session, inc: IncidentRecord) -> Dict[str, Any]:
    """Identify cross-org campaign spread across messages, users, and incidents."""
    iocs = _extract_campaign_iocs(db, inc)
    domains = iocs["domains"]

    matched_msg_ids = {inc.message_id} if inc.message_id else set()
    if domains:
        for u in db.query(UrlRecord).all():
            host = (urlparse(u.final_url).hostname or "").lower()
            if host in domains and u.message_id:
                matched_msg_ids.add(u.message_id)

    targeted_users = set()
    if inc.entity:
        targeted_users.add(inc.entity)
    if matched_msg_ids:
        for m in db.query(MessageRecord).filter(MessageRecord.id.in_(matched_msg_ids)).all():
            if m.recipient:
                targeted_users.add(m.recipient)

    linked_incidents = []
    if matched_msg_ids:
        for other in db.query(IncidentRecord).filter(IncidentRecord.message_id.in_(matched_msg_ids)).all():
            linked_incidents.append(other.id)
    if inc.id not in linked_incidents:
        linked_incidents.append(inc.id)

    compromised_logins = 0
    if targeted_users:
        compromised_logins = (
            db.query(LogEventRecord)
            .filter(LogEventRecord.user.in_(targeted_users), LogEventRecord.is_anomaly == True)  # noqa: E712
            .count()
        )

    score = min(100, int(len(targeted_users) * 18 + len(matched_msg_ids) * 12 + compromised_logins * 25))
    blast_sev = "CRITICAL" if score >= 70 else ("HIGH" if score >= 45 else ("MEDIUM" if score >= 20 else "LOW"))

    return {
        "incident_id": inc.id,
        "campaign_domains": domains,
        "targeted_users": sorted(targeted_users),
        "targeted_user_count": len(targeted_users),
        "linked_message_count": len(matched_msg_ids),
        "linked_incident_ids": sorted(linked_incidents),
        "compromised_logins": compromised_logins,
        "blast_radius_score": score,
        "blast_severity": blast_sev,
    }


def execute_auto_contain(db: Session, inc: IncidentRecord) -> Dict[str, Any]:
    """Autonomous SOAR: contain campaign incidents, blocklist IOCs, and log audit note."""
    blast = compute_blast_radius(db, inc)
    iocs = _extract_campaign_iocs(db, inc)
    now = datetime.now(timezone.utc)

    # 1. Contain all linked incidents
    contained_codes: List[str] = []
    for iid in blast["linked_incident_ids"]:
        target = db.query(IncidentRecord).filter(IncidentRecord.id == iid).first()
        if target:
            target.status = "CONTAINED"
            target.updated_at = now
            contained_codes.append(target.incident_code)

    # 2. Push campaign domains & sender to IOC blocklist
    blocked_iocs: List[str] = []
    candidates = [(d, "domain") for d in blast["campaign_domains"]]
    for s in iocs["senders"]:
        if "@" in s:
            addr = s.split("<")[-1].rstrip(">").strip().lower()
            candidates.append((addr, "email"))

    for val, ioc_type in candidates:
        exists = (
            db.query(IocListRecord)
            .filter(IocListRecord.list_type == "blocklist", IocListRecord.value == val)
            .first()
        )
        if not exists:
            db.add(IocListRecord(
                list_type="blocklist",
                ioc_type=ioc_type,
                value=val,
                note=f"Auto-contained via SOAR ({inc.incident_code})",
            ))
            blocked_iocs.append(val)

    # 3. Record SOAR audit note
    summary = (
        f"SOAR Autopilot contained {len(contained_codes)} incident(s) ({', '.join(contained_codes)}) "
        f"and blocklisted {len(blocked_iocs)} new IOC(s): {', '.join(blocked_iocs) or 'already blocklisted'}."
    )
    db.add(IncidentNoteRecord(incident_id=inc.id, author="SOAR Autopilot", note=summary))
    db.commit()

    return {
        "status": "CONTAINED",
        "contained_incidents": contained_codes,
        "newly_blocklisted_iocs": blocked_iocs,
        "targeted_users": blast["targeted_users"],
        "audit_note": summary,
    }


def build_stix_bundle(db: Session, inc: IncidentRecord) -> Dict[str, Any]:
    """Generate a STIX 2.1 Threat-Intelligence JSON bundle for SIEM/TIP ingestion."""
    iocs = _extract_campaign_iocs(db, inc)
    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    objects: List[Dict[str, Any]] = []

    inc_stix_id = _stix_id("incident")
    objects.append({
        "type": "incident",
        "spec_version": "2.1",
        "id": inc_stix_id,
        "created": now_iso,
        "modified": now_iso,
        "name": f"{inc.incident_code}: {inc.title}",
        "description": inc.summary_narrative,
        "labels": ["phishing", "quishing", inc.severity.lower()],
    })

    for d in iocs["domains"]:
        ind_id = _stix_id("indicator")
        objects.append({
            "type": "indicator",
            "spec_version": "2.1",
            "id": ind_id,
            "created": now_iso,
            "modified": now_iso,
            "name": f"Malicious domain: {d}",
            "pattern": f"[domain-name:value = '{d}']",
            "pattern_type": "stix",
            "valid_from": now_iso,
            "labels": ["malicious-activity", "phishing"],
        })
        objects.append({
            "type": "relationship",
            "spec_version": "2.1",
            "id": _stix_id("relationship"),
            "created": now_iso,
            "modified": now_iso,
            "relationship_type": "related-to",
            "source_ref": ind_id,
            "target_ref": inc_stix_id,
        })

    for u in iocs["urls"]:
        ind_id = _stix_id("indicator")
        safe_u = u.replace("'", "\\'")
        objects.append({
            "type": "indicator",
            "spec_version": "2.1",
            "id": ind_id,
            "created": now_iso,
            "modified": now_iso,
            "name": f"Malicious URL: {defang_url(u)}",
            "pattern": f"[url:value = '{safe_u}']",
            "pattern_type": "stix",
            "valid_from": now_iso,
            "labels": ["malicious-activity", "quishing"],
        })
        objects.append({
            "type": "relationship",
            "spec_version": "2.1",
            "id": _stix_id("relationship"),
            "created": now_iso,
            "modified": now_iso,
            "relationship_type": "indicates",
            "source_ref": ind_id,
            "target_ref": inc_stix_id,
        })

    return {
        "type": "bundle",
        "id": _stix_id("bundle"),
        "objects": objects,
    }
