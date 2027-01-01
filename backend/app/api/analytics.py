"""Real DB-backed Security Analytics & Global Search API (/api/v3)."""
from __future__ import annotations

from collections import Counter, defaultdict

from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from app.db.database import get_db
from app.db.models import (
    AlertRecord,
    CaseRecord,
    EvidenceRecord,
    IncidentRecord,
    IocListRecord,
    LogEventRecord,
    MessageRecord,
    PlaybookRunRecord,
    QrScanRecord,
    ThreatIntelRecord,
    UrlRecord,
)

router = APIRouter(prefix="/api/v3", tags=["Analytics & Search (v3)"])


@router.get("/analytics/overview")
def analytics_overview(db: Session = Depends(get_db)):
    messages = db.query(MessageRecord).all()
    incidents = db.query(IncidentRecord).all()
    alerts = db.query(AlertRecord).all()
    logs = db.query(LogEventRecord).all()
    cases = db.query(CaseRecord).all()
    evidence = db.query(EvidenceRecord).all()
    ti_items = db.query(ThreatIntelRecord).all()
    iocs = db.query(IocListRecord).all()
    pb_runs = db.query(PlaybookRunRecord).all()

    sev_dist = Counter(i.severity or "LOW" for i in incidents)
    inc_status_dist = Counter(i.status or "OPEN" for i in incidents)
    alert_sev_dist = Counter(a.severity or "LOW" for a in alerts)
    entity_counts = Counter(i.entity or "unknown" for i in incidents)
    analyst_cases = Counter(c.assignee or "unassigned" for c in cases)

    # Real date-bucketed threat trend (strictly from MessageRecord.created_at)
    daily_phish = defaultdict(int)
    daily_total = defaultdict(int)
    for m in messages:
        day = m.created_at.strftime("%Y-%m-%d") if m.created_at else "unknown"
        daily_total[day] += 1
        if (m.overall_probability or 0) >= 0.5:
            daily_phish[day] += 1
    days = sorted(daily_total.keys())[-14:]
    trend = [{"date": d, "scanned": daily_total[d], "threats": daily_phish[d]} for d in days]

    # Security posture score (100 minus weighted open risk, strictly from DB state)
    open_critical = sum(1 for i in incidents if i.status in ("OPEN", "INVESTIGATING") and i.severity == "CRITICAL")
    open_high = sum(1 for i in incidents if i.status in ("OPEN", "INVESTIGATING") and i.severity == "HIGH")
    contained_or_resolved = sum(1 for i in incidents if i.status in ("CONTAINED", "RESOLVED"))
    posture = 100 - min(60, open_critical * 12 + open_high * 6) + min(15, contained_or_resolved * 3)
    if any(not e.verified_ok for e in evidence):
        posture -= 15
    posture = max(0, min(100, posture))

    return {
        "totals": {
            "events_analyzed": len(messages) + len(logs),
            "messages": len(messages),
            "qrs_decoded": db.query(QrScanRecord).count(),
            "urls_analyzed": db.query(UrlRecord).count(),
            "threats_detected": sum(1 for m in messages if (m.overall_probability or 0) >= 0.5),
            "log_anomalies": sum(1 for l in logs if l.is_anomaly),
            "open_incidents": sum(1 for i in incidents if i.status in ("OPEN", "INVESTIGATING")),
            "critical_alerts": sum(1 for a in alerts if a.severity == "CRITICAL"),
            "active_cases": sum(1 for c in cases if c.status != "CLOSED"),
            "evidence_items": len(evidence),
            "ti_indicators": len(ti_items),
            "ioc_rules": len(iocs),
            "soar_runs": len(pb_runs),
        },
        "security_posture_score": posture,
        "incident_severity_distribution": dict(sev_dist),
        "incident_status_distribution": dict(inc_status_dist),
        "alert_severity_distribution": dict(alert_sev_dist),
        "top_targeted_entities": [{"entity": e, "incidents": c} for e, c in entity_counts.most_common(6)],
        "analyst_workload": [{"assignee": a, "cases": c} for a, c in analyst_cases.most_common(8)],
        "daily_trend": trend,
        "real_data_only": True,
    }


@router.get("/search")
def global_search(q: str = Query(..., min_length=1, max_length=128), db: Session = Depends(get_db)):
    like = f"%{q.strip()}%"
    incs = db.query(IncidentRecord).filter(
        (IncidentRecord.incident_code.ilike(like))
        | (IncidentRecord.title.ilike(like))
        | (IncidentRecord.entity.ilike(like))
    ).limit(6).all()
    cases = db.query(CaseRecord).filter(
        (CaseRecord.case_code.ilike(like)) | (CaseRecord.title.ilike(like))
    ).limit(6).all()
    tis = db.query(ThreatIntelRecord).filter(
        (ThreatIntelRecord.ioc_value.ilike(like)) | (ThreatIntelRecord.description.ilike(like))
    ).limit(6).all()
    evs = db.query(EvidenceRecord).filter(
        (EvidenceRecord.evidence_code.ilike(like))
        | (EvidenceRecord.title.ilike(like))
        | (EvidenceRecord.sha256_hash.ilike(like))
    ).limit(6).all()
    msgs = db.query(MessageRecord).filter(
        (MessageRecord.subject.ilike(like)) | (MessageRecord.recipient.ilike(like))
    ).limit(6).all()

    return {
        "query": q,
        "incidents": [{"id": x.id, "code": x.incident_code, "title": x.title, "severity": x.severity} for x in incs],
        "cases": [{"id": x.id, "code": x.case_code, "title": x.title, "status": x.status} for x in cases],
        "threat_intel": [{"id": x.id, "value": x.ioc_value, "reputation": x.reputation, "type": x.ioc_type} for x in tis],
        "evidence": [{"id": x.id, "code": x.evidence_code, "title": x.title, "sha256": x.sha256_hash[:16]} for x in evs],
        "messages": [{"id": x.id, "subject": x.subject, "recipient": x.recipient, "severity": x.severity} for x in msgs],
    }
