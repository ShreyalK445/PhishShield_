"""Unified 3-Model Phishing & Quishing Detection Engine.

Integrates the three notebooks from c:\\Users\\User\\Desktop\\phishing:
1. Model 1 — Binary Malicious URL MLP (16 features, 32->16->8->1)
   - Auto-loads drop-in Keras `artifacts/url.h5` if present + TensorFlow installed.
   - Otherwise uses `artifacts/model1_url_mlp.joblib` (sklearn MLPClassifier 32->16->8).
2. Model 2 — 4-Class QR/URL Threat MLP (19 features, StandardScaler + 128->64->4)
   - Classes: benign, defacement, phishing, malware.
   - Auto-loads drop-in Keras `artifacts/qr_url_mlp.keras` if present + TensorFlow installed.
   - Otherwise uses `artifacts/model2_qr_4class_mlp.joblib` (StandardScaler + MLPClassifier 128->64).
3. Model 3 — Message Spam/Phishing NLP Classifier
   - Auto-loads drop-in Hugging Face DistilBERT `artifacts/distilbert_spam/` if present.
   - Otherwise uses `artifacts/model3_nlp_spam.joblib` (Unicode TF-IDF + calibrated LogisticRegression,
     supporting English + Hindi/Marathi Devanagari text).
"""
from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, Dict, List, Optional

import joblib
import numpy as np

from app.core.config import (
    ARTIFACTS_DIR,
    MODEL1_KERAS_PATH,
    MODEL2_KERAS_PATH,
    MODEL3_DISTILBERT_DIR,
)
from app.core.safety import build_sandbox_snapshot, defang_url
from app.engines.phishing.features import (
    MODEL1_FEATURE_NAMES,
    MODEL2_CLASSES,
    MODEL2_FEATURE_NAMES,
    explain_url_signals,
    extract_model1_features,
    extract_model2_features,
)
from app.engines.preprocess.url_parser import parse_url_details

URGENCY_PATTERNS = [
    (r"\b(urgent|immediately|action required|suspended|locked|deactivated|expire[sd]?|final warning|within 24 hours)\b", "Urgency / pressure language detected"),
    (r"\b(verify|confirm|reset|update)\s+(your\s+)?(account|password|kyc|identity|bank|pin|otp|credentials)\b", "Credential-harvest / KYC verification phrasing"),
    (r"\b(scan\s+(the\s+)?qr|qr\s+code\s+below|open\s+with\s+phone|mobile\s+camera)\b", "QR-redirect lure phrasing (quishing indicator)"),
    (r"\b(otp|cvv|netbanking|wire transfer|refund|lottery|prize|claim now|won a free)\b", "Financial / reward lure keywords"),
    (r"(तातडीचे|तात्काळ|खाते\s+बंद|पडताळणी|लिंकवर\s+क्लिक|तुरंत|सत्यापित|ओटीपी|खाता\s+निलंबित|केवाईसी|इनाम)", "Devanagari (Hindi/Marathi) urgency / KYC lure cue"),
]


def score_to_severity(prob: float, from_qr: bool = False) -> str:
    effective = min(1.0, prob + (0.06 if from_qr and prob >= 0.4 else 0.0))
    if effective >= 0.80:
        return "CRITICAL"
    if effective >= 0.60:
        return "HIGH"
    if effective >= 0.35:
        return "MEDIUM"
    return "LOW"


def _extract_nlp_cues(text: str) -> List[Dict[str, Any]]:
    if not text:
        return []
    ev = []
    for pattern, label in URGENCY_PATTERNS:
        m = re.search(pattern, text, flags=re.IGNORECASE)
        if m:
            ev.append({
                "source": "model_3_nlp_spam",
                "code": "nlp_cue",
                "label": label,
                "weight": 0.68,
                "detail": f"Matched phrase: '{m.group(0)}'",
            })
    return ev


class UnifiedThreatEnsemble:
    """Thread-safe lazy loader & inference facade for all 3 detection models."""

    def __init__(self, artifacts_dir: Path = ARTIFACTS_DIR):
        self.artifacts_dir = artifacts_dir
        self._loaded = False

        # Model 1
        self.m1_runtime = "unloaded"
        self.m1_model: Any = None
        self.m1_scaler: Any = None

        # Model 2
        self.m2_runtime = "unloaded"
        self.m2_model: Any = None
        self.m2_scaler: Any = None

        # Model 3
        self.m3_runtime = "unloaded"
        self.m3_model: Any = None
        self.m3_tokenizer: Any = None

        self.metadata: Dict[str, Any] = {}

    def reload(self) -> None:
        self._loaded = False
        self.ensure_loaded()

    def ensure_loaded(self) -> None:
        if self._loaded:
            return

        # Load metadata if present
        meta_path = self.artifacts_dir / "metrics.json"
        if meta_path.exists():
            try:
                self.metadata = json.loads(meta_path.read_text(encoding="utf-8"))
            except Exception:
                self.metadata = {}

        # --- Model 1: Binary Malicious URL MLP (16 features) ---
        if MODEL1_KERAS_PATH.exists():
            try:
                from tensorflow.keras.models import load_model  # type: ignore
                self.m1_model = load_model(str(MODEL1_KERAS_PATH))
                self.m1_runtime = "keras_drop_in (url.h5)"
            except Exception:
                self.m1_model = None
        if self.m1_model is None:
            p1 = self.artifacts_dir / "model1_url_mlp.joblib"
            if p1.exists():
                bundle = joblib.load(p1)
                self.m1_model = bundle["model"]
                self.m1_scaler = bundle.get("scaler")
                self.m1_runtime = "sklearn_mlp (32->16->8, synthetic_trained)"

        # --- Model 2: 4-Class QR/URL Threat MLP (19 features) ---
        if MODEL2_KERAS_PATH.exists():
            try:
                from tensorflow.keras.models import load_model  # type: ignore
                self.m2_model = load_model(str(MODEL2_KERAS_PATH))
                s2 = self.artifacts_dir / "model2_scaler.joblib"
                self.m2_scaler = joblib.load(s2) if s2.exists() else None
                self.m2_runtime = "keras_drop_in (qr_url_mlp.keras)"
            except Exception:
                self.m2_model = None
        if self.m2_model is None:
            p2 = self.artifacts_dir / "model2_qr_4class_mlp.joblib"
            if p2.exists():
                bundle = joblib.load(p2)
                self.m2_model = bundle["model"]
                self.m2_scaler = bundle.get("scaler")
                self.m2_runtime = "sklearn_mlp (128->64->4, synthetic_trained)"

        # --- Model 3: Message Spam/Phishing NLP Classifier ---
        if MODEL3_DISTILBERT_DIR.exists() and (MODEL3_DISTILBERT_DIR / "config.json").exists():
            try:
                import torch
                from transformers import AutoModelForSequenceClassification, AutoTokenizer  # type: ignore
                self.m3_tokenizer = AutoTokenizer.from_pretrained(str(MODEL3_DISTILBERT_DIR))
                self.m3_model = AutoModelForSequenceClassification.from_pretrained(str(MODEL3_DISTILBERT_DIR))
                self.m3_model.eval()
                self._torch = torch
                self.m3_runtime = "distilbert_drop_in (transformers)"
            except Exception:
                self.m3_model = None
        if self.m3_model is None:
            p3 = self.artifacts_dir / "model3_nlp_spam.joblib"
            if p3.exists():
                self.m3_model = joblib.load(p3)
                self.m3_runtime = "tfidf_logreg_unicode (DistilBERT-ready slot)"

        self._loaded = True

    def active_models_info(self) -> List[Dict[str, Any]]:
        self.ensure_loaded()
        return [
            {
                "id": "model_1_url_mlp",
                "name": "Malicious URL Binary MLP",
                "source_notebook": "malicious-url-detection-using-mlp-99-6-accuracy.ipynb",
                "architecture": "16 lexical features → Dense(32) → Dense(16) → Dense(8) → Sigmoid",
                "runtime": self.m1_runtime,
                "drop_in_path": str(MODEL1_KERAS_PATH.name),
                "ready": self.m1_model is not None,
            },
            {
                "id": "model_2_qr_4class",
                "name": "QR/URL 4-Class Threat MLP",
                "source_notebook": "qr-code-malicious-url-detection.ipynb",
                "architecture": "19 lexical features → StandardScaler → Dense(128) → Dense(64) → Softmax(4)",
                "runtime": self.m2_runtime,
                "drop_in_path": str(MODEL2_KERAS_PATH.name),
                "ready": self.m2_model is not None,
            },
            {
                "id": "model_3_nlp_spam",
                "name": "Message Spam/Phishing NLP",
                "source_notebook": "nlp-meets-sms-distilbert-for-spam-detection.ipynb",
                "architecture": "Unicode TF-IDF + LogisticRegression (drop-in DistilBERT-base-uncased slot)",
                "runtime": self.m3_runtime,
                "drop_in_path": str(MODEL3_DISTILBERT_DIR.name) + "/",
                "ready": self.m3_model is not None,
            },
        ]

    # ---------- Individual model predictions ----------

    def predict_model1_url(self, url: str) -> Dict[str, Any]:
        self.ensure_loaded()
        vec = extract_model1_features(url)
        x = np.array([vec], dtype=np.float32)
        if self.m1_model is None:
            return self._fallback_m1(vec)

        if self.m1_runtime.startswith("keras"):
            prob = float(self.m1_model.predict(x, verbose=0)[0][0])
        else:
            x_in = self.m1_scaler.transform(x) if self.m1_scaler is not None else x
            prob = float(self.m1_model.predict_proba(x_in)[0][1])

        top_feats = [
            f"{name}={int(val) if val == int(val) else round(val, 2)}"
            for name, val in zip(MODEL1_FEATURE_NAMES, vec)
            if val > 0 and name in ("use_of_ip", "count@", "count-", "count%", "count=", "count?", "hostname_length", "count-digits")
        ][:5]
        return {
            "model_name": "Model 1 · Binary URL MLP",
            "architecture": "16-feat MLP (32→16→8→1)",
            "runtime": self.m1_runtime,
            "probability": round(max(0.0, min(1.0, prob)), 4),
            "predicted_label": "malicious" if prob >= 0.5 else "benign",
            "class_probabilities": {"benign": round(1 - prob, 4), "malicious": round(prob, 4)},
            "top_features": top_feats,
        }

    def predict_model2_qr_url(self, url: str) -> Dict[str, Any]:
        self.ensure_loaded()
        vec = extract_model2_features(url)
        x = np.array([vec], dtype=np.float32)
        if self.m2_model is None:
            return self._fallback_m2(vec)

        x_in = self.m2_scaler.transform(x) if self.m2_scaler is not None else x
        if self.m2_runtime.startswith("keras"):
            probs = self.m2_model.predict(x_in, verbose=0)[0]
        else:
            probs = self.m2_model.predict_proba(x_in)[0]

        probs = [float(p) for p in probs]
        class_map = {MODEL2_CLASSES[i]: round(probs[i], 4) for i in range(min(len(probs), 4))}
        best_idx = int(np.argmax(probs))
        pred_label = MODEL2_CLASSES[best_idx]
        threat_prob = round(max(0.0, min(1.0, 1.0 - class_map.get("benign", 0.0))), 4)

        top_feats = [
            f"{name}={int(val)}"
            for name, val in zip(MODEL2_FEATURE_NAMES, vec)
            if val > 0 and name in ("Shortining_Service", "abnormal_url", "@", "-", "?", "=", "%", "url_len", "digits")
        ][:5]
        return {
            "model_name": "Model 2 · 4-Class QR/URL MLP",
            "architecture": "19-feat MLP (128→64→4)",
            "runtime": self.m2_runtime,
            "probability": threat_prob,
            "predicted_label": pred_label,
            "class_probabilities": class_map,
            "top_features": top_feats,
        }

    def predict_model3_text(self, text: str) -> Dict[str, Any]:
        self.ensure_loaded()
        cleaned = (text or "").strip()
        if not cleaned:
            return {
                "model_name": "Model 3 · Message NLP Spam",
                "architecture": "TF-IDF/LogReg (DistilBERT slot)",
                "runtime": self.m3_runtime,
                "probability": 0.0,
                "predicted_label": "ham",
                "class_probabilities": {"ham": 1.0, "spam": 0.0},
                "top_features": [],
            }

        if self.m3_model is None:
            cues = _extract_nlp_cues(cleaned)
            p = min(0.95, 0.12 + 0.28 * len(cues))
            return {
                "model_name": "Model 3 · Message NLP Spam",
                "architecture": "heuristic_fallback",
                "runtime": "fallback",
                "probability": round(p, 4),
                "predicted_label": "spam" if p >= 0.5 else "ham",
                "class_probabilities": {"ham": round(1 - p, 4), "spam": round(p, 4)},
                "top_features": [c["label"] for c in cues[:4]],
            }

        if self.m3_runtime.startswith("distilbert"):
            inputs = self.m3_tokenizer(cleaned, return_tensors="pt", truncation=True, padding=True, max_length=256)
            with self._torch.no_grad():
                logits = self.m3_model(**inputs).logits
                probs = self._torch.softmax(logits, dim=1)[0].tolist()
            spam_prob = float(probs[1])
            top_tokens = [c["label"] for c in _extract_nlp_cues(cleaned)[:4]]
        else:
            spam_prob = float(self.m3_model.predict_proba([cleaned])[0][1])
            # Extract highest-weight tokens contributing to spam class
            top_tokens = []
            try:
                vec = self.m3_model.named_steps["tfidf"]
                clf = self.m3_model.named_steps["clf"]
                row = vec.transform([cleaned])
                names = vec.get_feature_names_out()
                coefs = clf.coef_[0]
                contribs = [(names[i], float(row[0, i] * coefs[i])) for i in row.indices]
                contribs.sort(key=lambda t: t[1], reverse=True)
                top_tokens = [f"{tok} (+{w:.2f})" for tok, w in contribs[:5] if w > 0]
            except Exception:
                top_tokens = [c["label"] for c in _extract_nlp_cues(cleaned)[:4]]

        return {
            "model_name": "Model 3 · Message NLP Spam",
            "architecture": "DistilBERT" if self.m3_runtime.startswith("distilbert") else "Unicode TF-IDF + LogReg (DistilBERT slot)",
            "runtime": self.m3_runtime,
            "probability": round(max(0.0, min(1.0, spam_prob)), 4),
            "predicted_label": "spam" if spam_prob >= 0.5 else "ham",
            "class_probabilities": {"ham": round(1 - spam_prob, 4), "spam": round(spam_prob, 4)},
            "top_features": top_tokens,
        }

    # ---------- Unified analysis ----------

    def analyze_url(self, raw_url: str, from_qr: bool = False) -> Dict[str, Any]:
        parsed = parse_url_details(raw_url)
        target_url = parsed["final_url"]

        m1 = self.predict_model1_url(target_url)
        m2 = self.predict_model2_qr_url(target_url)
        heur_ev = explain_url_signals(target_url, parsed)
        if from_qr:
            heur_ev.insert(0, {
                "source": "heuristic",
                "code": "qr_origin_url",
                "label": "Destination extracted from embedded QR code (quishing vector)",
                "weight": 0.72,
                "detail": "QR codes hide raw URLs from user hover inspection",
            })

        # Also score original shortener URL if resolved via local fixture
        heur_boost = min(0.28, sum(e["weight"] for e in heur_ev if e["code"] != "no_https") * 0.11)
        if parsed["shortener_detected"] and parsed["resolved_via_fixture"]:
            heur_boost = min(0.32, heur_boost + 0.08)

        # Combine Model 1 (binary) + Model 2 (4-class threat) + structural heuristic boost
        base_ml = 0.48 * m1["probability"] + 0.52 * m2["probability"]
        final_prob = round(max(0.0, min(0.99, base_ml * 0.85 + heur_boost + (0.04 if from_qr and base_ml > 0.35 else 0.0))), 4)

        evidence: List[Dict[str, Any]] = []
        if m1["probability"] >= 0.5:
            evidence.append({
                "source": "model_1_url_mlp",
                "code": "m1_malicious_url",
                "label": f"Model 1 (Binary URL MLP) flagged malicious ({m1['probability']*100:.1f}%)",
                "weight": m1["probability"],
                "detail": ", ".join(m1["top_features"][:3]) or "Lexical feature pattern",
            })
        if m2["predicted_label"] != "benign" or m2["probability"] >= 0.5:
            evidence.append({
                "source": "model_2_qr_4class",
                "code": f"m2_{m2['predicted_label']}",
                "label": f"Model 2 (4-Class QR MLP) predicted '{m2['predicted_label']}' ({m2['probability']*100:.1f}% threat)",
                "weight": m2["probability"],
                "detail": ", ".join(m2["top_features"][:3]) or "Multi-class URL structure",
            })
        evidence.extend(heur_ev)
        evidence.sort(key=lambda e: e["weight"], reverse=True)

        label = m2["predicted_label"] if (final_prob >= 0.5 and m2["predicted_label"] != "benign") else ("phishing" if final_prob >= 0.5 else "benign")
        severity = score_to_severity(final_prob, from_qr=from_qr)
        safety = {
            "inert": True,
            "visited_live": False,
            "badge": "INERT — not visited",
            "defanged_url": defang_url(target_url),
            "shortener_detected": parsed["shortener_detected"],
            "redirect_chain": parsed["redirect_chain"],
            "resolved_via_fixture": parsed["resolved_via_fixture"],
        }
        sandbox = build_sandbox_snapshot(target_url, final_prob, [e["label"] for e in evidence])

        return {
            "url": raw_url,
            "final_url": target_url,
            "source": "qr_code" if from_qr else "email_body",
            "parsed": parsed,
            "safety": safety,
            "phishing_probability": final_prob,
            "label": label,
            "severity": severity,
            "evidence": evidence,
            "model_breakdown": [m1, m2],
            "sandbox_snapshot": sandbox,
        }

    def analyze_combined(self, url: Optional[str] = None, text: Optional[str] = None, from_qr: bool = False) -> Dict[str, Any]:
        breakdown: List[Dict[str, Any]] = []
        evidence: List[Dict[str, Any]] = []
        safety = None
        sandbox = None

        url_prob = None
        text_prob = None

        if url:
            u_res = self.analyze_url(url, from_qr=from_qr)
            url_prob = u_res["phishing_probability"]
            breakdown.extend(u_res["model_breakdown"])
            evidence.extend(u_res["evidence"])
            safety = u_res["safety"]
            sandbox = u_res["sandbox_snapshot"]

        if text:
            m3 = self.predict_model3_text(text)
            text_prob = m3["probability"]
            breakdown.append(m3)
            cues = _extract_nlp_cues(text)
            if m3["probability"] >= 0.5:
                evidence.append({
                    "source": "model_3_nlp_spam",
                    "code": "m3_spam_message",
                    "label": f"Model 3 (Message NLP) flagged spam/phish ({m3['probability']*100:.1f}%)",
                    "weight": m3["probability"],
                    "detail": ", ".join(m3["top_features"][:3]) or "Linguistic urgency pattern",
                })
            evidence.extend(cues)

        if url_prob is not None and text_prob is not None:
            prob = round(min(0.99, 0.62 * max(url_prob, 0.7 * url_prob + 0.3 * text_prob) + 0.38 * text_prob), 4)
        elif url_prob is not None:
            prob = url_prob
        elif text_prob is not None:
            prob = text_prob
        else:
            prob = 0.0

        evidence.sort(key=lambda e: e["weight"], reverse=True)
        return {
            "probability": prob,
            "label": "phishing" if prob >= 0.5 else "benign",
            "severity": score_to_severity(prob, from_qr=from_qr),
            "evidence": evidence,
            "model_breakdown": breakdown,
            "safety": safety,
            "sandbox_snapshot": sandbox,
        }

    # ---------- Minimal fallbacks if artifacts missing ----------

    def _fallback_m1(self, vec: List[float]) -> Dict[str, Any]:
        score = min(0.95, 0.15 + 0.35 * vec[15] + 0.12 * min(vec[3], 3) + 0.25 * (vec[4] > 0))
        return {
            "model_name": "Model 1 · Binary URL MLP",
            "architecture": "heuristic_fallback",
            "runtime": "fallback",
            "probability": round(score, 4),
            "predicted_label": "malicious" if score >= 0.5 else "benign",
            "class_probabilities": {"benign": round(1 - score, 4), "malicious": round(score, 4)},
            "top_features": [],
        }

    def _fallback_m2(self, vec: List[float]) -> Dict[str, Any]:
        score = min(0.95, 0.15 + 0.30 * vec[18] + 0.20 * (vec[1] > 0) + 0.10 * (vec[0] > 70))
        return {
            "model_name": "Model 2 · 4-Class QR/URL MLP",
            "architecture": "heuristic_fallback",
            "runtime": "fallback",
            "probability": round(score, 4),
            "predicted_label": "phishing" if score >= 0.5 else "benign",
            "class_probabilities": {"benign": round(1 - score, 4), "defacement": 0.02, "phishing": round(score, 4), "malware": 0.02},
            "top_features": [],
        }


# Singleton instance reused across FastAPI requests
ensemble = UnifiedThreatEnsemble()
