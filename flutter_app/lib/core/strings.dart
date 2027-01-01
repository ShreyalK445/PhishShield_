/// Centralized UI strings (single localization source for PhishShield).
class AppStrings {
  static const appName = 'PHISHSHIELD';
  static const appSubtitle = 'FZ-1 · Quishing-to-Incident Unified SOC';
  static const runDemo = 'Run Demo';
  static const runRegionalDemo = 'Run HI/MR Demo';
  static const safetyBadge = 'INERT — not visited';
  static const offlineBanner =
      'Backend API unreachable. Start FastAPI: uvicorn app.main:app --reload';

  // Nav labels
  static const navDashboard = 'Dashboard';
  static const navIngest = 'Ingest';
  static const navAnalysis = 'Analysis';
  static const navAnomalies = 'Anomalies';
  static const navIncidents = 'Incidents';
  static const navMetrics = 'Metrics';
  static const navFeedback = 'Feedback';

  // Dashboard
  static const kpiMessages = 'Messages Scanned';
  static const kpiQrs = 'QRs Decoded';
  static const kpiPhishing = 'Phishing Hits';
  static const kpiIncidents = 'Open Incidents';
  static const trendTitle = '24h Threat Activity';
  static const alertsFeedTitle = 'Latest Detection Alerts';
  static const modelsTitle = 'Integrated Detection Models (3)';

  // Empty states
  static const emptyAlerts =
      'No alerts yet. Click "Run Demo" to execute the full offline quishing-to-incident pipeline.';
  static const emptyAnalysis =
      'No analyzed messages yet. Ingest an .eml file, paste text, or run the one-click demo.';
  static const emptyAnomalies =
      'No authentication logs ingested yet. Upload a CSV or click "Run Demo".';
  static const emptyIncidents =
      'No correlated incidents yet. Run the demo or correlate a scanned message.';
  static const emptyFeedback =
      'No analyst verdicts recorded yet. Review detections below to build the retraining queue.';

  // Sample regional phishing text for quick paste testing
  static const regionalSampleText =
      'तातडीचे: तुमचे बँक खाते २४ तासांत बंद केले जाईल. कृपया QR कोड स्कॅन करून OTP सह KYC पडताळणी तात्काळ पूर्ण करा. http://fz-short.local/kyc-hi-44';
  static const englishSampleText =
      'URGENT: Your corporate Office365 account has been suspended. Verify your password immediately via http://fz-short.local/mfa-reset-91';
}
