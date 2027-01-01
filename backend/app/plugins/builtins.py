"""Built-in Detection & SOAR plugins (drop more plugins here to extend PhishShield)."""
from __future__ import annotations

import re
from typing import Any, Dict, List

from app.plugins.base import ThreatPlugin


class SuspiciousSchemeDetectorPlugin(ThreatPlugin):
    id = "scheme_detector"
    name = "QR & URI Scheme Abuse Detector"
    version = "1.0.0"
    kind = "detector"
    description = "Flags dangerous non-HTTP URI schemes (javascript:, data:, upi:, bitcoin:, file:) in QR payloads or messages."
    enabled = True

    DANGEROUS_SCHEMES = ("javascript:", "data:", "vbscript:", "file:", "upi://pay", "bitcoin:")

    def execute(self, context: Dict[str, Any]) -> Dict[str, Any]:
        text = f"{context.get('url', '')} {context.get('text', '')}".lower()
        hits = [s for s in self.DANGEROUS_SCHEMES if s in text]
        return {
            "plugin_id": self.id,
            "matched": len(hits) > 0,
            "schemes": hits,
            "risk_boost": 0.45 if hits else 0.0,
            "summary": f"Detected risky URI scheme(s): {', '.join(hits)}" if hits else "No risky non-HTTP schemes found.",
        }


class CredentialPatternPlugin(ThreatPlugin):
    id = "credential_pattern_detector"
    name = "Sensitive Token & OTP Lure Detector"
    version = "1.0.0"
    kind = "detector"
    description = "Detects social-engineering requests for MFA codes, recovery seeds, PAN/Aadhaar, or banking PINs."
    enabled = True

    PATTERNS = [
        (r"\b(seed\s*phrase|recovery\s*phrase|private\s*key)\b", "Crypto wallet seed lure"),
        (r"\b(pan\s*card|aadhaar|ssn|social\s*security)\b", "National ID / KYC harvest lure"),
        (r"\b(2fa\s*code|mfa\s*code|otp\s*code|atm\s*pin)\b", "MFA / OTP / PIN interception lure"),
    ]

    def execute(self, context: Dict[str, Any]) -> Dict[str, Any]:
        text = f"{context.get('text', '')} {context.get('subject', '')}"
        matches: List[str] = []
        for pat, label in self.PATTERNS:
            if re.search(pat, text, flags=re.IGNORECASE):
                matches.append(label)
        return {
            "plugin_id": self.id,
            "matched": len(matches) > 0,
            "findings": matches,
            "risk_boost": min(0.5, 0.25 * len(matches)),
            "summary": "; ".join(matches) if matches else "No sensitive token lures detected.",
        }


class WebhookPayloadPlugin(ThreatPlugin):
    id = "soar_webhook_formatter"
    name = "Slack / Teams / SIEM Alert Formatter"
    version = "1.0.0"
    kind = "soar"
    description = "Generates an inert, ready-to-send Slack/SIEM webhook JSON payload for an incident (zero outbound calls)."
    enabled = True

    def execute(self, context: Dict[str, Any]) -> Dict[str, Any]:
        inc = context.get("incident") or {}
        code = inc.get("incident_code", "INC-DEMO")
        sev = inc.get("severity", "HIGH")
        entity = inc.get("entity", "unknown@corp.local")
        title = inc.get("title", "Phishing / Quishing Incident")
        payload = {
            "channel": "#soc-alerts",
            "username": "Firewall-Zero-SOAR",
            "text": f"[{sev}] {code}: {title} (Entity: {entity})",
            "attachments": [
                {
                    "color": "#ef4444" if sev in ("CRITICAL", "HIGH") else "#19d8e8",
                    "fields": [
                        {"title": "Incident", "value": code, "short": True},
                        {"title": "Severity", "value": sev, "short": True},
                        {"title": "Target Entity", "value": entity, "short": True},
                        {"title": "Status", "value": inc.get("status", "OPEN"), "short": True},
                    ],
                }
            ],
        }
        return {
            "plugin_id": self.id,
            "inert_preview": True,
            "webhook_payload": payload,
        }


PLUGIN_REGISTRY: Dict[str, ThreatPlugin] = {
    p.id: p
    for p in (
        SuspiciousSchemeDetectorPlugin(),
        CredentialPatternPlugin(),
        WebhookPayloadPlugin(),
    )
}
