"""Tests for new SOC features: header spoofing, lookalike domains, IOC lists, incident workflow/playbooks/md export, and batch ingest."""
from __future__ import annotations

import sys
from pathlib import Path

from fastapi.testclient import TestClient

BACKEND_DIR = Path(__file__).resolve().parent.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.main import app  # noqa: E402
from app.engines.preprocess.email_parser import parse_eml_bytes  # noqa: E402
from app.engines.preprocess.url_parser import parse_url_details  # noqa: E402


def test_email_header_spoofing_and_lookalike_detection():
    raw_eml = (
        b"From: \"PayPal Support\" <alerts@evil-login.tk>\r\n"
        b"Reply-To: harvest@attacker-mail.xyz\r\n"
        b"Return-Path: <bounce@other-domain.ru>\r\n"
        b"Authentication-Results: mx.corp.local; spf=fail; dkim=fail; dmarc=fail\r\n"
        b"To: analyst@corp.local\r\n"
        b"Subject: Urgent Account Verification\r\n\r\n"
        b"Please verify at http://paypa1.com/signin\r\n"
    )
    parsed = parse_eml_bytes(raw_eml)
    ha = parsed["header_analysis"]
    assert ha["spf"] == "fail"
    assert ha["dkim"] == "fail"
    assert ha["dmarc"] == "fail"
    assert ha["reply_to_mismatch"] is True
    assert ha["display_name_spoof"] is True
    assert ha["spoofing_risk_score"] > 0.5

    u = parse_url_details("http://paypa1.com/signin")
    assert "paypal" in u["lookalike_brands"]


def test_ioc_lists_and_enforcement():
    with TestClient(app) as client:
        # Add blocklist entry
        r = client.post("/api/lists", json={
            "list_type": "blocklist",
            "ioc_type": "domain",
            "value": "bad-ioc-test.example",
            "note": "Unit test IOC",
        })
        assert r.status_code == 200
        ioc_id = r.json()["id"]

        # Ingest message with blocklisted domain -> forced CRITICAL
        ing = client.post("/api/ingest/email", data={
            "subject": "Hello",
            "raw_text": "Check http://bad-ioc-test.example/home",
            "recipient": "tester@corp.local",
        })
        assert ing.status_code == 200
        assert ing.json()["severity"] == "CRITICAL"
        assert ing.json()["overall_probability"] >= 0.95

        # Cleanup
        d = client.delete(f"/api/lists/{ioc_id}")
        assert d.status_code == 200


def test_incident_workflow_notes_playbook_and_markdown():
    with TestClient(app) as client:
        demo = client.post("/api/demo/run")
        assert demo.status_code == 200
        inc_id = demo.json()["incident"]["id"]

        st = client.patch(f"/api/incidents/{inc_id}/status", json={"status": "INVESTIGATING"})
        assert st.status_code == 200
        assert st.json()["status"] == "INVESTIGATING"

        note = client.post(f"/api/incidents/{inc_id}/notes", json={"author": "Test Analyst", "note": "Verified IOC"})
        assert note.status_code == 200
        assert note.json()["note"] == "Verified IOC"

        pb = client.get(f"/api/incidents/{inc_id}/playbook")
        assert pb.status_code == 200
        assert len(pb.json()["remediation_steps"]) >= 3

        md = client.get(f"/api/incidents/{inc_id}/report?format=md")
        assert md.status_code == 200
        assert "# Incident Report:" in md.text


def test_batch_csv_ingest():
    csv_bytes = (
        b"url,text,subject,recipient\n"
        b"http://secure-verify.tk/login,Urgent verify your account now,Alert 1,u1@corp.local\n"
        b"https://docs.python.org/3/,Python documentation link,Docs,u2@corp.local\n"
    )
    with TestClient(app) as client:
        r = client.post("/api/ingest/batch", files=[("files", ("batch.csv", csv_bytes, "text/csv"))])
        assert r.status_code == 200
        body = r.json()
        assert body["total"] == 2
        assert len(body["items"]) == 2


def test_counterfactual_killchain_blast_soar_and_stix():
    with TestClient(app) as client:
        ex = client.post("/api/classify/explain", json={
            "url": "http://paypal.verify-login.tk/secure/auth/verify",
            "text": "Urgent: your account is suspended, verify immediately!",
            "from_qr": True,
        })
        assert ex.status_code == 200
        assert len(ex.json()["counterfactuals"]) >= 3

        demo = client.post("/api/demo/run")
        assert demo.status_code == 200
        inc_id = demo.json()["incident"]["id"]

        graph = client.get(f"/api/incidents/{inc_id}/graph")
        assert graph.status_code == 200
        assert len(graph.json()["nodes"]) >= 3
        assert len(graph.json()["edges"]) >= 2

        blast = client.get(f"/api/incidents/{inc_id}/blast-radius")
        assert blast.status_code == 200
        assert blast.json()["blast_radius_score"] >= 1

        soar = client.post(f"/api/incidents/{inc_id}/auto-contain")
        assert soar.status_code == 200
        assert soar.json()["status"] == "CONTAINED"

        stix = client.get(f"/api/incidents/{inc_id}/stix")
        assert stix.status_code == 200
        bundle = stix.json()
        assert bundle["type"] == "bundle"
        assert any(o["type"] == "incident" for o in bundle["objects"])
        assert any(o["type"] == "indicator" for o in bundle["objects"])


def test_plugins_list_toggle_and_run():
    with TestClient(app) as client:
        lst = client.get("/api/plugins")
        assert lst.status_code == 200
        assert len(lst.json()) >= 3

        run1 = client.post("/api/plugins/scheme_detector/run", json={"url": "upi://pay?pa=scam@bank"})
        assert run1.status_code == 200
        assert run1.json()["matched"] is True

        tog = client.post("/api/plugins/scheme_detector/toggle")
        assert tog.status_code == 200
        assert tog.json()["enabled"] is False

        # Re-enable so state stays clean
        client.post("/api/plugins/scheme_detector/toggle")


