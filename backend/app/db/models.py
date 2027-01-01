"""ORM models: messages, urls, qr_scans, log_events, alerts, incidents, feedback, latency_metrics."""
from datetime import datetime, timezone
from sqlalchemy import Boolean, Column, DateTime, Float, ForeignKey, Integer, String, Text
from sqlalchemy.orm import relationship

from app.db.database import Base


def _utcnow():
    return datetime.now(timezone.utc)


class MessageRecord(Base):
    __tablename__ = "messages"

    id = Column(Integer, primary_key=True, index=True)
    subject = Column(String(512), default="")
    sender = Column(String(256), default="")
    recipient = Column(String(256), index=True, default="")
    body_text = Column(Text, default="")
    language_hint = Column(String(32), default="en")
    msg_timestamp = Column(String(64), default="")
    overall_probability = Column(Float, default=0.0)
    overall_label = Column(String(32), default="benign")
    severity = Column(String(16), default="LOW")
    evidence_json = Column(Text, default="[]")
    model_breakdown_json = Column(Text, default="[]")
    message_cls_json = Column(Text, default="{}")
    raw_headers_json = Column(Text, default="{}")
    latency_ms = Column(Float, default=0.0)
    created_at = Column(DateTime, default=_utcnow)

    urls = relationship("UrlRecord", back_populates="message", cascade="all, delete-orphan")
    qr_scans = relationship("QrScanRecord", back_populates="message", cascade="all, delete-orphan")


class UrlRecord(Base):
    __tablename__ = "urls"

    id = Column(Integer, primary_key=True, index=True)
    message_id = Column(Integer, ForeignKey("messages.id"), nullable=True, index=True)
    url = Column(Text, nullable=False)
    final_url = Column(Text, nullable=False)
    source = Column(String(32), default="email_body")  # email_body | qr_code | direct
    phishing_probability = Column(Float, default=0.0)
    label = Column(String(32), default="benign")
    severity = Column(String(16), default="LOW")
    parsed_json = Column(Text, default="{}")
    safety_json = Column(Text, default="{}")
    evidence_json = Column(Text, default="[]")
    model_breakdown_json = Column(Text, default="[]")
    sandbox_json = Column(Text, default="{}")
    created_at = Column(DateTime, default=_utcnow)

    message = relationship("MessageRecord", back_populates="urls")


class QrScanRecord(Base):
    __tablename__ = "scans"

    id = Column(Integer, primary_key=True, index=True)
    message_id = Column(Integer, ForeignKey("messages.id"), nullable=True, index=True)
    filename = Column(String(256), default="")
    source_part = Column(String(128), default="image_upload")
    qr_index = Column(Integer, default=0)
    payload = Column(Text, default="")
    defanged_payload = Column(Text, default="")
    decoder = Column(String(64), default="opencv")
    confidence = Column(Float, default=0.0)
    image_b64_thumb = Column(Text, default="")
    safety_json = Column(Text, default="{}")
    classification_json = Column(Text, default="{}")
    latency_ms = Column(Float, default=0.0)
    created_at = Column(DateTime, default=_utcnow)

    message = relationship("MessageRecord", back_populates="qr_scans")


class LogEventRecord(Base):
    __tablename__ = "log_events"

    id = Column(Integer, primary_key=True, index=True)
    timestamp = Column(String(64), index=True)
    user = Column(String(256), index=True)
    action = Column(String(64), default="login")
    status = Column(String(32), default="success")
    src_ip = Column(String(64), default="0.0.0.0")
    country = Column(String(16), default="")
    city = Column(String(64), default="")
    lat = Column(Float, default=0.0)
    lon = Column(Float, default=0.0)
    device = Column(String(128), default="")
    user_agent = Column(String(256), default="")
    failure_streak = Column(Integer, default=0)
    is_anomaly = Column(Boolean, default=False, index=True)
    anomaly_score = Column(Float, default=0.0)
    severity = Column(String(16), default="LOW")
    reasons_json = Column(Text, default="[]")
    rule_flags_json = Column(Text, default="[]")
    travel_info_json = Column(Text, default="{}")
    baseline_comparison_json = Column(Text, default="{}")
    created_at = Column(DateTime, default=_utcnow)


class IncidentRecord(Base):
    __tablename__ = "incidents"

    id = Column(Integer, primary_key=True, index=True)
    incident_code = Column(String(64), unique=True, index=True)
    message_id = Column(Integer, ForeignKey("messages.id"), nullable=True, index=True)
    title = Column(String(512), nullable=False)
    entity = Column(String(256), index=True, default="")
    severity = Column(String(16), default="HIGH")
    risk_score = Column(Float, default=0.0)
    status = Column(String(32), default="OPEN")
    consolidated_alert_count = Column(Integer, default=1)
    summary_narrative = Column(Text, default="")
    timeline_json = Column(Text, default="[]")
    evidence_json = Column(Text, default="[]")
    model_breakdown_json = Column(Text, default="[]")
    safety_json = Column(Text, default="{}")
    assignee = Column(String(128), default="unassigned")
    sla_due_at = Column(String(64), default="")
    created_at = Column(DateTime, default=_utcnow)
    updated_at = Column(DateTime, default=_utcnow, onupdate=_utcnow)

    alerts = relationship("AlertRecord", back_populates="incident", cascade="all, delete-orphan")


class AlertRecord(Base):
    __tablename__ = "alerts"

    id = Column(Integer, primary_key=True, index=True)
    incident_id = Column(Integer, ForeignKey("incidents.id"), nullable=True, index=True)
    alert_type = Column(String(64), default="generic")  # message_nlp | qr_url_threat | log_anomaly
    title = Column(String(512), default="")
    entity = Column(String(256), index=True, default="")
    severity = Column(String(16), default="MEDIUM")
    risk_score = Column(Float, default=0.0)
    explanation = Column(Text, default="")
    timestamp = Column(String(64), default="")
    artifact_id = Column(String(128), default="")
    status = Column(String(32), default="NEW")
    assignee = Column(String(128), default="unassigned")
    dedup_key = Column(String(256), default="")
    occurrence_count = Column(Integer, default=1)
    created_at = Column(DateTime, default=_utcnow)

    incident = relationship("IncidentRecord", back_populates="alerts")


class FeedbackRecord(Base):
    __tablename__ = "feedback"

    id = Column(Integer, primary_key=True, index=True)
    artifact_id = Column(String(128), index=True)
    artifact_type = Column(String(32), default="message")
    verdict = Column(String(32), nullable=False)  # confirmed_phish | false_positive | confirmed_benign
    text_sample = Column(Text, nullable=True)
    url_sample = Column(Text, nullable=True)
    analyst_note = Column(Text, nullable=True)
    used_for_retrain = Column(Boolean, default=False)
    created_at = Column(DateTime, default=_utcnow)


class LatencyRecord(Base):
    __tablename__ = "latency_metrics"

    id = Column(Integer, primary_key=True, index=True)
    operation = Column(String(64), index=True)
    latency_ms = Column(Float, nullable=False)
    created_at = Column(DateTime, default=_utcnow)


class IocListRecord(Base):
    __tablename__ = "ioc_lists"

    id = Column(Integer, primary_key=True, index=True)
    list_type = Column(String(16), index=True, nullable=False)  # allowlist | blocklist
    ioc_type = Column(String(16), default="domain")  # domain | email | ip
    value = Column(String(256), index=True, nullable=False)
    note = Column(String(512), default="")
    created_at = Column(DateTime, default=_utcnow)


class IncidentNoteRecord(Base):
    __tablename__ = "incident_notes"

    id = Column(Integer, primary_key=True, index=True)
    incident_id = Column(Integer, ForeignKey("incidents.id"), index=True, nullable=False)
    author = Column(String(128), default="SOC Analyst")
    note = Column(Text, nullable=False)
    created_at = Column(DateTime, default=_utcnow)


# ---------- PhishShield 3.0 Enterprise Models ----------

class SchemaMigrationRecord(Base):
    __tablename__ = "schema_migrations"

    version = Column(String(64), primary_key=True)
    description = Column(String(256), default="")
    applied_at = Column(DateTime, default=_utcnow)


class UserRecord(Base):
    __tablename__ = "users"

    id = Column(Integer, primary_key=True, index=True)
    username = Column(String(64), unique=True, index=True, nullable=False)
    email = Column(String(256), unique=True, index=True, nullable=False)
    full_name = Column(String(128), default="")
    role = Column(String(32), index=True, default="viewer")  # admin | analyst | manager | viewer
    password_hash = Column(String(256), nullable=False)
    is_active = Column(Boolean, default=True)
    failed_attempts = Column(Integer, default=0)
    locked_until = Column(DateTime, nullable=True)
    last_login_at = Column(DateTime, nullable=True)
    created_at = Column(DateTime, default=_utcnow)


class SessionRecord(Base):
    __tablename__ = "sessions"

    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id"), index=True, nullable=False)
    token_hash = Column(String(128), unique=True, index=True, nullable=False)
    ip_address = Column(String(64), default="")
    user_agent = Column(String(256), default="")
    expires_at = Column(DateTime, nullable=False)
    revoked = Column(Boolean, default=False)
    created_at = Column(DateTime, default=_utcnow)


class AuditEventRecord(Base):
    __tablename__ = "audit_events"

    id = Column(Integer, primary_key=True, index=True)
    actor = Column(String(128), index=True, default="system")
    role = Column(String(32), default="system")
    action = Column(String(128), index=True, nullable=False)
    resource_type = Column(String(64), default="")
    resource_id = Column(String(128), default="")
    status = Column(String(32), default="success")  # success | denied | failed
    detail_json = Column(Text, default="{}")
    ip_address = Column(String(64), default="")
    created_at = Column(DateTime, index=True, default=_utcnow)


class ThreatIntelRecord(Base):
    __tablename__ = "threat_intel_iocs"

    id = Column(Integer, primary_key=True, index=True)
    ioc_value = Column(String(512), index=True, nullable=False)
    ioc_type = Column(String(32), index=True, default="domain")  # domain | url | ip | sha256 | email
    reputation = Column(String(32), index=True, default="suspicious")  # malicious | suspicious | benign | unknown
    confidence = Column(Float, default=0.75)
    source = Column(String(128), default="FZ-Local-Offline-Feed")
    tags_json = Column(Text, default="[]")
    description = Column(Text, default="")
    hit_count = Column(Integer, default=0)
    first_seen = Column(DateTime, default=_utcnow)
    last_seen = Column(DateTime, default=_utcnow)
    created_at = Column(DateTime, default=_utcnow)


class CaseRecord(Base):
    __tablename__ = "cases"

    id = Column(Integer, primary_key=True, index=True)
    case_code = Column(String(64), unique=True, index=True, nullable=False)
    title = Column(String(512), nullable=False)
    incident_id = Column(Integer, ForeignKey("incidents.id"), nullable=True, index=True)
    assignee = Column(String(128), index=True, default="unassigned")
    priority = Column(String(16), index=True, default="HIGH")  # CRITICAL | HIGH | MEDIUM | LOW
    status = Column(String(32), index=True, default="OPEN")  # OPEN | IN_PROGRESS | ESCALATED | CLOSED
    sla_due_at = Column(DateTime, nullable=True)
    description = Column(Text, default="")
    resolution = Column(Text, default="")
    created_by = Column(String(128), default="system")
    created_at = Column(DateTime, default=_utcnow)
    updated_at = Column(DateTime, default=_utcnow, onupdate=_utcnow)


class CaseNoteRecord(Base):
    __tablename__ = "case_notes"

    id = Column(Integer, primary_key=True, index=True)
    case_id = Column(Integer, ForeignKey("cases.id"), index=True, nullable=False)
    author = Column(String(128), default="SOC Analyst")
    note = Column(Text, nullable=False)
    created_at = Column(DateTime, default=_utcnow)


class EvidenceRecord(Base):
    __tablename__ = "evidence_items"

    id = Column(Integer, primary_key=True, index=True)
    evidence_code = Column(String(64), unique=True, index=True, nullable=False)
    case_id = Column(Integer, ForeignKey("cases.id"), nullable=True, index=True)
    incident_id = Column(Integer, ForeignKey("incidents.id"), nullable=True, index=True)
    title = Column(String(256), nullable=False)
    evidence_type = Column(String(64), default="artifact")  # email | qr_image | url_snapshot | log_excerpt | file
    filename = Column(String(256), default="")
    storage_path = Column(String(512), default="")
    size_bytes = Column(Integer, default=0)
    sha256_hash = Column(String(128), index=True, nullable=False)
    collected_by = Column(String(128), default="system")
    collected_at = Column(DateTime, default=_utcnow)
    metadata_json = Column(Text, default="{}")
    verified_ok = Column(Boolean, default=True)
    last_verified_at = Column(DateTime, nullable=True)


class EvidenceCustodyRecord(Base):
    __tablename__ = "evidence_custody"

    id = Column(Integer, primary_key=True, index=True)
    evidence_id = Column(Integer, ForeignKey("evidence_items.id"), index=True, nullable=False)
    actor = Column(String(128), default="system")
    action = Column(String(64), nullable=False)  # COLLECTED | VIEWED | VERIFIED | EXPORTED | INTEGRITY_FAILED
    note = Column(Text, default="")
    created_at = Column(DateTime, default=_utcnow)


class NotificationRecord(Base):
    __tablename__ = "notifications"

    id = Column(Integer, primary_key=True, index=True)
    target_role = Column(String(32), index=True, default="all")  # all | admin | analyst | manager | viewer
    title = Column(String(256), nullable=False)
    body = Column(Text, default="")
    category = Column(String(64), default="incident")  # incident | assignment | sla | soar | security
    severity = Column(String(16), default="MEDIUM")
    link_page = Column(String(64), default="dashboard")
    is_read = Column(Boolean, index=True, default=False)
    created_at = Column(DateTime, index=True, default=_utcnow)


class PlaybookRunRecord(Base):
    __tablename__ = "playbook_runs"

    id = Column(Integer, primary_key=True, index=True)
    playbook_id = Column(String(64), index=True, nullable=False)
    playbook_name = Column(String(256), nullable=False)
    incident_id = Column(Integer, ForeignKey("incidents.id"), nullable=True, index=True)
    mode = Column(String(32), default="SIMULATION")  # SIMULATION | LIVE_APPROVED
    status = Column(String(32), index=True, default="COMPLETED")  # PENDING_APPROVAL | COMPLETED | ROLLED_BACK | REJECTED
    triggered_by = Column(String(128), default="system")
    approved_by = Column(String(128), nullable=True)
    actions_json = Column(Text, default="[]")
    result_json = Column(Text, default="{}")
    rollback_json = Column(Text, default="{}")
    created_at = Column(DateTime, default=_utcnow)
