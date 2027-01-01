class SafetyInfo {
  final bool inert;
  final bool visitedLive;
  final String badge;
  final String defangedUrl;
  final bool shortenerDetected;
  final List<String> redirectChain;
  final bool resolvedViaFixture;

  const SafetyInfo({
    required this.inert,
    required this.visitedLive,
    required this.badge,
    required this.defangedUrl,
    required this.shortenerDetected,
    required this.redirectChain,
    required this.resolvedViaFixture,
  });

  factory SafetyInfo.fromJson(Map<String, dynamic> j) => SafetyInfo(
        inert: j['inert'] ?? true,
        visitedLive: j['visited_live'] ?? false,
        badge: (j['badge'] ?? 'INERT — not visited').toString(),
        defangedUrl: (j['defanged_url'] ?? '').toString(),
        shortenerDetected: j['shortener_detected'] ?? false,
        redirectChain: (j['redirect_chain'] as List? ?? []).map((e) => e.toString()).toList(),
        resolvedViaFixture: j['resolved_via_fixture'] ?? false,
      );
}

class EvidenceItem {
  final String source;
  final String code;
  final String label;
  final double weight;
  final String? detail;

  const EvidenceItem({
    required this.source,
    required this.code,
    required this.label,
    required this.weight,
    this.detail,
  });

  factory EvidenceItem.fromJson(Map<String, dynamic> j) => EvidenceItem(
        source: (j['source'] ?? '').toString(),
        code: (j['code'] ?? '').toString(),
        label: (j['label'] ?? '').toString(),
        weight: (j['weight'] ?? 0).toDouble(),
        detail: j['detail']?.toString(),
      );
}

class ModelScoreDetail {
  final String modelName;
  final String architecture;
  final String runtime;
  final double probability;
  final String predictedLabel;
  final Map<String, double> classProbabilities;
  final List<String> topFeatures;

  const ModelScoreDetail({
    required this.modelName,
    required this.architecture,
    required this.runtime,
    required this.probability,
    required this.predictedLabel,
    required this.classProbabilities,
    required this.topFeatures,
  });

  factory ModelScoreDetail.fromJson(Map<String, dynamic> j) {
    final rawMap = (j['class_probabilities'] as Map? ?? {});
    return ModelScoreDetail(
      modelName: (j['model_name'] ?? '').toString(),
      architecture: (j['architecture'] ?? '').toString(),
      runtime: (j['runtime'] ?? '').toString(),
      probability: (j['probability'] ?? 0).toDouble(),
      predictedLabel: (j['predicted_label'] ?? '').toString(),
      classProbabilities: rawMap.map((k, v) => MapEntry(k.toString(), (v as num).toDouble())),
      topFeatures: (j['top_features'] as List? ?? []).map((e) => e.toString()).toList(),
    );
  }
}

class ChildAlert {
  final int id;
  final String alertType;
  final String title;
  final String severity;
  final double riskScore;
  final String explanation;
  final String timestamp;
  final String entity;
  final String artifactId;

  const ChildAlert({
    required this.id,
    required this.alertType,
    required this.title,
    required this.severity,
    required this.riskScore,
    required this.explanation,
    required this.timestamp,
    required this.entity,
    required this.artifactId,
  });

  factory ChildAlert.fromJson(Map<String, dynamic> j) => ChildAlert(
        id: (j['id'] ?? 0) as int,
        alertType: (j['alert_type'] ?? '').toString(),
        title: (j['title'] ?? '').toString(),
        severity: (j['severity'] ?? 'LOW').toString(),
        riskScore: (j['risk_score'] ?? 0).toDouble(),
        explanation: (j['explanation'] ?? '').toString(),
        timestamp: (j['timestamp'] ?? '').toString(),
        entity: (j['entity'] ?? '').toString(),
        artifactId: (j['artifact_id'] ?? '').toString(),
      );
}

class TimelineEvent {
  final int order;
  final String timestamp;
  final String stage;
  final String title;
  final String description;
  final String severity;
  final String sourceEngine;

  const TimelineEvent({
    required this.order,
    required this.timestamp,
    required this.stage,
    required this.title,
    required this.description,
    required this.severity,
    required this.sourceEngine,
  });

  factory TimelineEvent.fromJson(Map<String, dynamic> j) => TimelineEvent(
        order: (j['order'] ?? 0) as int,
        timestamp: (j['timestamp'] ?? '').toString(),
        stage: (j['stage'] ?? '').toString(),
        title: (j['title'] ?? '').toString(),
        description: (j['description'] ?? '').toString(),
        severity: (j['severity'] ?? 'MEDIUM').toString(),
        sourceEngine: (j['source_engine'] ?? '').toString(),
      );
}

class IncidentItem {
  final int id;
  final String incidentCode;
  final String title;
  final String entity;
  final String severity;
  final double riskScore;
  final String status;
  final int consolidatedAlertCount;
  final String summaryNarrative;
  final String createdAt;
  final int? messageId;
  final List<TimelineEvent> timeline;
  final List<ChildAlert> childAlerts;
  final List<EvidenceItem> evidence;
  final List<ModelScoreDetail> modelBreakdown;
  final SafetyInfo? safety;

  const IncidentItem({
    required this.id,
    required this.incidentCode,
    required this.title,
    required this.entity,
    required this.severity,
    required this.riskScore,
    required this.status,
    required this.consolidatedAlertCount,
    required this.summaryNarrative,
    required this.createdAt,
    this.messageId,
    required this.timeline,
    required this.childAlerts,
    required this.evidence,
    required this.modelBreakdown,
    this.safety,
  });

  factory IncidentItem.fromJson(Map<String, dynamic> j) => IncidentItem(
        id: (j['id'] ?? 0) as int,
        incidentCode: (j['incident_code'] ?? '').toString(),
        title: (j['title'] ?? '').toString(),
        entity: (j['entity'] ?? '').toString(),
        severity: (j['severity'] ?? 'HIGH').toString(),
        riskScore: (j['risk_score'] ?? 0).toDouble(),
        status: (j['status'] ?? 'OPEN').toString(),
        consolidatedAlertCount: (j['consolidated_alert_count'] ?? 1) as int,
        summaryNarrative: (j['summary_narrative'] ?? '').toString(),
        createdAt: (j['created_at'] ?? '').toString(),
        messageId: j['message_id'] as int?,
        timeline: (j['timeline'] as List? ?? [])
            .map((e) => TimelineEvent.fromJson(Map<String, dynamic>.from(e)))
            .toList(),
        childAlerts: (j['child_alerts'] as List? ?? [])
            .map((e) => ChildAlert.fromJson(Map<String, dynamic>.from(e)))
            .toList(),
        evidence: (j['evidence'] as List? ?? [])
            .map((e) => EvidenceItem.fromJson(Map<String, dynamic>.from(e)))
            .toList(),
        modelBreakdown: (j['model_breakdown'] as List? ?? [])
            .map((e) => ModelScoreDetail.fromJson(Map<String, dynamic>.from(e)))
            .toList(),
        safety: j['safety'] != null
            ? SafetyInfo.fromJson(Map<String, dynamic>.from(j['safety']))
            : null,
      );
}

class MessageItem {
  final int id;
  final String subject;
  final String sender;
  final String recipient;
  final String timestamp;
  final String bodyPreview;
  final String languageHint;
  final double overallProbability;
  final String overallLabel;
  final String severity;
  final int qrCount;
  final int urlCount;
  final double latencyMs;
  final List<EvidenceItem> evidence;
  final List<ModelScoreDetail> modelBreakdown;
  final List<Map<String, dynamic>> urls;
  final List<Map<String, dynamic>> qrScans;

  const MessageItem({
    required this.id,
    required this.subject,
    required this.sender,
    required this.recipient,
    required this.timestamp,
    required this.bodyPreview,
    required this.languageHint,
    required this.overallProbability,
    required this.overallLabel,
    required this.severity,
    required this.qrCount,
    required this.urlCount,
    required this.latencyMs,
    required this.evidence,
    required this.modelBreakdown,
    required this.urls,
    required this.qrScans,
  });

  factory MessageItem.fromJson(Map<String, dynamic> j) => MessageItem(
        id: (j['id'] ?? 0) as int,
        subject: (j['subject'] ?? '').toString(),
        sender: (j['sender'] ?? '').toString(),
        recipient: (j['recipient'] ?? '').toString(),
        timestamp: (j['timestamp'] ?? '').toString(),
        bodyPreview: (j['body_preview'] ?? '').toString(),
        languageHint: (j['language_hint'] ?? 'en').toString(),
        overallProbability: (j['overall_probability'] ?? 0).toDouble(),
        overallLabel: (j['overall_label'] ?? 'benign').toString(),
        severity: (j['severity'] ?? 'LOW').toString(),
        qrCount: (j['qr_count'] ?? 0) as int,
        urlCount: (j['url_count'] ?? 0) as int,
        latencyMs: (j['latency_ms'] ?? 0).toDouble(),
        evidence: (j['evidence'] as List? ?? [])
            .map((e) => EvidenceItem.fromJson(Map<String, dynamic>.from(e)))
            .toList(),
        modelBreakdown: (j['model_breakdown'] as List? ?? [])
            .map((e) => ModelScoreDetail.fromJson(Map<String, dynamic>.from(e)))
            .toList(),
        urls: (j['urls'] as List? ?? []).map((e) => Map<String, dynamic>.from(e)).toList(),
        qrScans: (j['qr_scans'] as List? ?? []).map((e) => Map<String, dynamic>.from(e)).toList(),
      );
}

class LogAnomalyItem {
  final int id;
  final String timestamp;
  final String user;
  final String action;
  final String status;
  final String srcIp;
  final String country;
  final String city;
  final String device;
  final int failureStreak;
  final bool isAnomaly;
  final double anomalyScore;
  final String severity;
  final List<String> reasons;
  final List<String> ruleFlags;
  final Map<String, dynamic>? travelInfo;
  final Map<String, dynamic> baselineComparison;

  const LogAnomalyItem({
    required this.id,
    required this.timestamp,
    required this.user,
    required this.action,
    required this.status,
    required this.srcIp,
    required this.country,
    required this.city,
    required this.device,
    required this.failureStreak,
    required this.isAnomaly,
    required this.anomalyScore,
    required this.severity,
    required this.reasons,
    required this.ruleFlags,
    this.travelInfo,
    required this.baselineComparison,
  });

  factory LogAnomalyItem.fromJson(Map<String, dynamic> j) => LogAnomalyItem(
        id: (j['id'] ?? 0) as int,
        timestamp: (j['timestamp'] ?? '').toString(),
        user: (j['user'] ?? '').toString(),
        action: (j['action'] ?? '').toString(),
        status: (j['status'] ?? '').toString(),
        srcIp: (j['src_ip'] ?? '').toString(),
        country: (j['country'] ?? '').toString(),
        city: (j['city'] ?? '').toString(),
        device: (j['device'] ?? '').toString(),
        failureStreak: (j['failure_streak'] ?? 0) as int,
        isAnomaly: j['is_anomaly'] ?? false,
        anomalyScore: (j['anomaly_score'] ?? 0).toDouble(),
        severity: (j['severity'] ?? 'LOW').toString(),
        reasons: (j['reasons'] as List? ?? []).map((e) => e.toString()).toList(),
        ruleFlags: (j['rule_flags'] as List? ?? []).map((e) => e.toString()).toList(),
        travelInfo: j['travel_info'] != null
            ? Map<String, dynamic>.from(j['travel_info'])
            : null,
        baselineComparison: Map<String, dynamic>.from(j['baseline_comparison'] ?? {}),
      );
}

class DashboardSummary {
  final int messagesScanned;
  final int qrsDecoded;
  final int phishingHits;
  final int logAnomalies;
  final int openIncidents;
  final int consolidatedAlertsTotal;
  final double avgLatencyMs;
  final List<Map<String, dynamic>> trend24h;
  final List<ChildAlert> latestAlerts;
  final List<Map<String, dynamic>> activeModels;

  const DashboardSummary({
    required this.messagesScanned,
    required this.qrsDecoded,
    required this.phishingHits,
    required this.logAnomalies,
    required this.openIncidents,
    required this.consolidatedAlertsTotal,
    required this.avgLatencyMs,
    required this.trend24h,
    required this.latestAlerts,
    required this.activeModels,
  });

  factory DashboardSummary.fromJson(Map<String, dynamic> j) => DashboardSummary(
        messagesScanned: (j['messages_scanned'] ?? 0) as int,
        qrsDecoded: (j['qrs_decoded'] ?? 0) as int,
        phishingHits: (j['phishing_hits'] ?? 0) as int,
        logAnomalies: (j['log_anomalies'] ?? 0) as int,
        openIncidents: (j['open_incidents'] ?? 0) as int,
        consolidatedAlertsTotal: (j['consolidated_alerts_total'] ?? 0) as int,
        avgLatencyMs: (j['avg_latency_ms'] ?? 0).toDouble(),
        trend24h: (j['trend_24h'] as List? ?? []).map((e) => Map<String, dynamic>.from(e)).toList(),
        latestAlerts: (j['latest_alerts'] as List? ?? [])
            .map((e) => ChildAlert.fromJson(Map<String, dynamic>.from(e)))
            .toList(),
        activeModels:
            (j['active_models'] as List? ?? []).map((e) => Map<String, dynamic>.from(e)).toList(),
      );
}
