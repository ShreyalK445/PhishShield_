"""Pydantic v2 API schemas for PhishShield."""
from __future__ import annotations

from datetime import datetime
from typing import Any, Dict, List, Optional
from pydantic import BaseModel, Field


# ---------- Common ----------

class EvidenceItem(BaseModel):
    source: str = Field(..., description="model_1_url_mlp | model_2_qr_4class | model_3_nlp_spam | heuristic")
    code: str
    label: str
    weight: float = Field(0.0, description="Contribution strength 0..1")
    detail: Optional[str] = None


class ModelScoreDetail(BaseModel):
    model_name: str
    architecture: str
    runtime: str
    probability: float
    predicted_label: str
    class_probabilities: Optional[Dict[str, float]] = None
    top_features: List[str] = Field(default_factory=list)


class SafetyInfo(BaseModel):
    inert: bool = True
    visited_live: bool = False
    badge: str = "INERT — not visited"
    defanged_url: str = ""
    shortener_detected: bool = False
    redirect_chain: List[str] = Field(default_factory=list)
    resolved_via_fixture: bool = False


class StageTiming(BaseModel):
    stage: str
    latency_ms: float


# ---------- QR & URL ----------

class QrDecodeItem(BaseModel):
    qr_index: int
    payload: str
    defanged_payload: str
    decoder: str
    confidence: float
    source_part: str = "image_upload"
    bounding_box: Optional[List[List[int]]] = None
    safety: SafetyInfo
    classification: Optional[Dict[str, Any]] = None


class UrlAnalysisItem(BaseModel):
    url: str
    final_url: str
    source: str  # "email_body" | "qr_code" | "direct"
    parsed: Dict[str, Any]
    safety: SafetyInfo
    phishing_probability: float
    label: str
    severity: str
    evidence: List[EvidenceItem] = Field(default_factory=list)
    model_breakdown: List[ModelScoreDetail] = Field(default_factory=list)
    sandbox_snapshot: Optional[Dict[str, Any]] = None


# ---------- Ingest ----------

class EmailIngestResponse(BaseModel):
    message_id: int
    subject: str
    sender: str
    recipient: str
    timestamp: str
    body_preview: str
    language_hint: str
    header_analysis: Optional[Dict[str, Any]] = None
    extracted_urls: List[UrlAnalysisItem] = Field(default_factory=list)
    qr_results: List[QrDecodeItem] = Field(default_factory=list)
    message_classification: Optional[ModelScoreDetail] = None
    overall_probability: float
    overall_label: str
    severity: str
    evidence: List[EvidenceItem] = Field(default_factory=list)
    stage_timings: List[StageTiming] = Field(default_factory=list)
    total_latency_ms: float


class QrIngestResponse(BaseModel):
    scan_id: int
    filename: str
    qr_count: int
    qr_results: List[QrDecodeItem] = Field(default_factory=list)
    stage_timings: List[StageTiming] = Field(default_factory=list)
    total_latency_ms: float


# ---------- Classify ----------

class ClassifyRequest(BaseModel):
    url: Optional[str] = None
    text: Optional[str] = None
    from_qr: bool = False


class ClassifyResponse(BaseModel):
    probability: float
    label: str
    severity: str
    evidence: List[EvidenceItem] = Field(default_factory=list)
    model_breakdown: List[ModelScoreDetail] = Field(default_factory=list)
    safety: Optional[SafetyInfo] = None
    sandbox_snapshot: Optional[Dict[str, Any]] = None
    latency_ms: float


# ---------- Logs & Anomaly ----------

class LogEventIn(BaseModel):
    timestamp: str
    user: str
    action: str = "login"
    status: str = "success"
    src_ip: str = "0.0.0.0"
    country: str = "IN"
    city: str = "Pune"
    lat: float = 18.5204
    lon: float = 73.8567
    device: str = "Windows-Chrome"
    user_agent: str = "Mozilla/5.0"
    failure_streak: int = 0
    baseline_work_start: Optional[int] = 9
    baseline_work_end: Optional[int] = 19
    baseline_country: Optional[str] = "IN"
    baseline_city: Optional[str] = "Pune"
    baseline_device: Optional[str] = "Windows-Chrome"


class LogAnomalyResult(BaseModel):
    id: Optional[int] = None
    timestamp: str
    user: str
    action: str
    status: str
    src_ip: str
    country: str
    city: str
    lat: float
    lon: float
    device: str
    failure_streak: int
    is_anomaly: bool
    anomaly_score: float
    severity: str
    reasons: List[str] = Field(default_factory=list)
    rule_flags: List[str] = Field(default_factory=list)
    travel_info: Optional[Dict[str, Any]] = None
    baseline_comparison: Dict[str, Any] = Field(default_factory=dict)


class LogIngestResponse(BaseModel):
    total_events: int
    anomaly_count: int
    affected_users: List[str] = Field(default_factory=list)
    events: List[LogAnomalyResult] = Field(default_factory=list)
    stage_timings: List[StageTiming] = Field(default_factory=list)
    total_latency_ms: float


# ---------- Correlation & Incidents ----------

class CorrelateRequest(BaseModel):
    message_id: int
    window_hours: int = 72


class TimelineEvent(BaseModel):
    order: int
    timestamp: str
    stage: str
    title: str
    description: str
    severity: str
    source_engine: str
    artifact_ref: Optional[str] = None


class ChildAlert(BaseModel):
    id: int
    alert_type: str  # "message_nlp" | "qr_url_threat" | "log_anomaly"
    title: str
    severity: str
    risk_score: float
    explanation: str
    timestamp: str
    entity: str
    artifact_id: Optional[str] = None


class IncidentResponse(BaseModel):
    id: int
    incident_code: str
    title: str
    entity: str
    severity: str
    risk_score: float
    status: str
    consolidated_alert_count: int
    summary_narrative: str
    created_at: str
    updated_at: str
    message_id: Optional[int] = None
    timeline: List[TimelineEvent] = Field(default_factory=list)
    child_alerts: List[ChildAlert] = Field(default_factory=list)
    evidence: List[EvidenceItem] = Field(default_factory=list)
    model_breakdown: List[ModelScoreDetail] = Field(default_factory=list)
    safety: Optional[SafetyInfo] = None


# ---------- Feedback ----------

class FeedbackRequest(BaseModel):
    artifact_id: str
    artifact_type: str = "message"  # "message" | "url" | "qr" | "incident"
    verdict: str = Field(..., description="confirmed_phish | false_positive | confirmed_benign")
    text_sample: Optional[str] = None
    url_sample: Optional[str] = None
    analyst_note: Optional[str] = None


class FeedbackItemResponse(BaseModel):
    id: int
    artifact_id: str
    artifact_type: str
    verdict: str
    analyst_note: Optional[str]
    used_for_retrain: bool
    created_at: str


class RetrainResponse(BaseModel):
    status: str
    samples_incorporated: int
    before_metrics: Dict[str, Any]
    after_metrics: Dict[str, Any]
    delta: Dict[str, float]
    retrained_at: str


# ---------- Dashboard / Metrics ----------

class DashboardSummary(BaseModel):
    messages_scanned: int
    qrs_decoded: int
    phishing_hits: int
    log_anomalies: int
    open_incidents: int
    consolidated_alerts_total: int
    avg_latency_ms: float
    trend_24h: List[Dict[str, Any]] = Field(default_factory=list)
    latest_alerts: List[ChildAlert] = Field(default_factory=list)
    active_models: List[Dict[str, Any]] = Field(default_factory=list)
