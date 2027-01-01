"""End-to-end pytest suite for Firewall Zero (FZ-1)."""
from __future__ import annotations

import socket
import sys
import time
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

BACKEND_ROOT = Path(__file__).resolve().parents[1]
if str(BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT))

from app.core.config import FIXTURES_DIR
from app.core.schemas import LogEventIn
from app.engines.anomaly.engine import analyze_log_events
from app.engines.phishing.ensemble import ensemble
from app.engines.qr_engine import decode_qr_images
from app.main import app


@pytest.fixture(scope="session")
def client():
    with TestClient(app) as c:
        yield c


def test_health_and_three_models_loaded(client):
    r = client.get("/health")
    assert r.status_code == 200
    data = r.json()
    assert data["status"] == "ok"
    assert data["inert_safety_mode"] is True
    assert data["models_loaded"] == 3


def test_offline_qr_decode_fixture():
    qr_path = FIXTURES_DIR / "qr_sample.png"
    assert qr_path.exists()
    hits = decode_qr_images(qr_path.read_bytes(), source_part="qr_sample.png")
    assert len(hits) >= 1
    assert hits[0]["payload"] == "http://fz-short.local/mfa-reset-91"
    assert hits[0]["safety"]["inert"] is True
    assert hits[0]["safety"]["visited_live"] is False
    assert hits[0]["safety"]["resolved_via_fixture"] is True


def test_no_outbound_network_calls_during_scan(monkeypatch, client):
    """HARD SAFETY TEST: assert zero socket/outbound network connections occur."""
    def _blocked_connect(*args, **kwargs):
        raise AssertionError("SAFETY VIOLATION: Outbound network connection attempted!")

    monkeypatch.setattr(socket, "create_connection", _blocked_connect)
    monkeypatch.setattr(socket, "getaddrinfo", _blocked_connect)

    eml_path = FIXTURES_DIR / "phishing_quishing.eml"
    r = client.post(
        "/api/ingest/email",
        files={"file": ("phishing_quishing.eml", eml_path.read_bytes(), "message/rfc822")},
    )
    assert r.status_code == 200
    data = r.json()
    assert data["overall_probability"] >= 0.5
    assert len(data["qr_results"]) >= 1
    assert data["qr_results"][0]["safety"]["visited_live"] is False


def test_impossible_travel_rule():
    events = [
        LogEventIn(timestamp="2026-12-30T09:00:00", user="u@corp.local", country="IN", city="Pune", lat=18.5204, lon=73.8567),
        LogEventIn(timestamp="2026-12-30T09:40:00", user="u@corp.local", country="DE", city="Frankfurt", lat=50.1109, lon=8.6821, device="Unknown-Linux"),
    ]
    res = analyze_log_events(events)
    assert len(res) == 2
    assert res[1]["is_anomaly"] is True
    assert "impossible_travel" in res[1]["rule_flags"]
    assert res[1]["travel_info"]["speed_kmh"] > 900


def test_full_demo_correlation_and_latency(client):
    t0 = time.perf_counter()
    r = client.post("/api/demo/run")
    elapsed_ms = (time.perf_counter() - t0) * 1000
    assert r.status_code == 200
    data = r.json()
    inc = data["incident"]
    # Consolidated 3 alerts into 1 incident
    assert inc["consolidated_alert_count"] == 3
    assert len(inc["child_alerts"]) == 3
    assert inc["severity"] in ("HIGH", "CRITICAL")
    assert len(inc["timeline"]) >= 5
    # Verify end-to-end latency < 2000ms
    assert elapsed_ms < 2000.0

    # Verify HTML & JSON report exports
    rj = client.get(f"/api/incidents/{inc['id']}/report?format=json")
    assert rj.status_code == 200
    rh = client.get(f"/api/incidents/{inc['id']}/report?format=html")
    assert rh.status_code == 200
    assert "INERT" in rh.text


def test_classify_benign_vs_phishing_and_regional():
    benign = ensemble.analyze_combined(
        url="https://docs.github.com/en/get-started",
        text="Hi team, attached are the sprint notes for tomorrow's meeting.",
    )
    phish = ensemble.analyze_combined(
        url="http://paypal.verify-account-88.secure-login.tk/login/verify?session=99182",
        text="URGENT! Your account has been suspended. Verify your password immediately.",
        from_qr=True,
    )
    hi_phish = ensemble.analyze_combined(
        text="तातडीचे: तुमचे बँक खाते बंद केले जाईल. कृपया QR कोड स्कॅन करून KYC पडताळणी तात्काळ पूर्ण करा.",
    )
    assert phish["probability"] > benign["probability"]
    assert phish["probability"] >= 0.6
    assert hi_phish["probability"] >= 0.5
    assert len(phish["model_breakdown"]) == 3


def test_metrics_and_feedback_endpoints(client):
    rm = client.get("/api/metrics")
    assert rm.status_code == 200
    m = rm.json()
    assert m["roc_auc"] >= 0.85
    assert "Internal" in m["benchmark_label"] or m["is_organizer_test_set"]

    rf = client.post("/api/feedback", json={
        "artifact_id": "msg:1",
        "artifact_type": "message",
        "verdict": "confirmed_phish",
        "analyst_note": "Verified quishing test sample",
    })
    assert rf.status_code == 200
    assert rf.json()["pending_retrain_count"] >= 1
