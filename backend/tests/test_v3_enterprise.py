"""Comprehensive test suite for PhishShield 3.0 enterprise features."""
from __future__ import annotations

import sys
from pathlib import Path

from fastapi.testclient import TestClient

BACKEND_DIR = Path(__file__).resolve().parent.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.main import app  # noqa: E402


def _login(client: TestClient, username: str, password: str) -> dict:
    r = client.post("/api/v3/auth/login", json={"username": username, "password": password})
    assert r.status_code == 200, r.text
    return r.json()


def test_security_headers_present():
    with TestClient(app) as client:
        r = client.get("/health")
        assert r.status_code == 200
        assert r.headers.get("X-Content-Type-Options") == "nosniff"
        assert r.headers.get("X-Frame-Options") == "DENY"
        assert r.headers.get("Referrer-Policy") == "no-referrer"
        assert r.headers.get("X-Request-ID")


def test_auth_rbac_lockout_and_audit():
    with TestClient(app) as client:
        # Admin login & /me
        admin = _login(client, "admin", "Admin@FWZero3!")
        admin_h = {"Authorization": f"Bearer {admin['access_token']}"}
        me = client.get("/api/v3/auth/me", headers=admin_h)
        assert me.status_code == 200
        assert me.json()["role"] == "admin"

        # Viewer forbidden from /api/v3/users
        viewer = _login(client, "viewer", "Viewer@FWZero3!")
        viewer_h = {"Authorization": f"Bearer {viewer['access_token']}"}
        denied = client.get("/api/v3/users", headers=viewer_h)
        assert denied.status_code == 403

        # Admin can list users
        ok = client.get("/api/v3/users", headers=admin_h)
        assert ok.status_code == 200
        assert len(ok.json()) >= 4

        # Audit logs recorded
        aud = client.get("/api/v3/audit?action=auth.login")
        assert aud.status_code == 200
        assert aud.json()["total"] >= 1

        # Logout revokes session
        lo = client.post("/api/v3/auth/logout", headers=viewer_h)
        assert lo.status_code == 200
        assert client.get("/api/v3/auth/me", headers=viewer_h).status_code == 401


def test_threat_intel_enrich_and_export():
    with TestClient(app) as client:
        enrich = client.post("/api/v3/ti/enrich", json={"indicator": "http://paypa1.com/login"})
        assert enrich.status_code == 200
        data = enrich.json()
        assert data["offline_mode"] is True
        assert data["visited_live"] is False
        assert data["reputation"] == "malicious"

        exp_json = client.get("/api/v3/ti/export?format=json")
        assert exp_json.status_code == 200
        assert exp_json.json()["count"] >= 5

        exp_csv = client.get("/api/v3/ti/export?format=csv")
        assert exp_csv.status_code == 200
        assert "ioc_value" in exp_csv.text


def test_cases_evidence_vault_and_integrity():
    with TestClient(app) as client:
        # Case CRUD
        c = client.post("/api/v3/cases", json={
            "title": "Test Quishing Case",
            "priority": "HIGH",
            "assignee": "analyst",
        })
        assert c.status_code == 200
        cid = c.json()["id"]

        n = client.post(f"/api/v3/cases/{cid}/notes", json={"note": "Investigating sender headers."})
        assert n.status_code == 200

        u = client.patch(f"/api/v3/cases/{cid}", json={"status": "CLOSED", "resolution": "Contained"})
        assert u.status_code == 200
        assert u.json()["status"] == "CLOSED"

        # Digital Forensics Evidence Vault
        ev = client.post("/api/v3/evidence", data={
            "title": "Suspicious Headers Excerpt",
            "evidence_type": "log_excerpt",
            "case_id": str(cid),
            "text_content": "Authentication-Results: spf=fail dkim=fail",
        })
        assert ev.status_code == 200
        ev_id = ev.json()["id"]
        assert len(ev.json()["sha256_hash"]) == 64

        ver = client.post(f"/api/v3/evidence/{ev_id}/verify")
        assert ver.status_code == 200
        assert ver.json()["verified_ok"] is True

        cust = client.get(f"/api/v3/evidence/{ev_id}/custody")
        assert cust.status_code == 200
        actions = [e["action"] for e in cust.json()["events"]]
        assert "COLLECTED" in actions and "VERIFIED" in actions


def test_soar_simulation_approval_and_rollback():
    with TestClient(app) as client:
        demo = client.post("/api/demo/run")
        assert demo.status_code == 200
        inc_id = demo.json()["incident"]["id"]

        # Simulation mode runs safely without approval
        sim = client.post("/api/v3/soar/run", json={
            "playbook_id": "pb_campaign_contain",
            "incident_id": inc_id,
            "mode": "SIMULATION",
        })
        assert sim.status_code == 200
        assert sim.json()["status"] == "COMPLETED"

        # Analyst requesting LIVE high-impact playbook requires approval
        analyst = _login(client, "analyst", "Analyst@FWZero3!")
        analyst_h = {"Authorization": f"Bearer {analyst['access_token']}"}
        pending = client.post("/api/v3/soar/run", headers=analyst_h, json={
            "playbook_id": "pb_campaign_contain",
            "incident_id": inc_id,
            "mode": "LIVE",
        })
        assert pending.status_code == 200
        assert pending.json()["status"] == "PENDING_APPROVAL"
        run_id = pending.json()["id"]

        # Analyst cannot self-approve
        assert client.post(f"/api/v3/soar/runs/{run_id}/approve", headers=analyst_h).status_code == 403

        # Manager approves
        mgr = _login(client, "manager", "Manager@FWZero3!")
        mgr_h = {"Authorization": f"Bearer {mgr['access_token']}"}
        approved = client.post(f"/api/v3/soar/runs/{run_id}/approve", headers=mgr_h)
        assert approved.status_code == 200
        assert approved.json()["status"] == "COMPLETED"

        # Rollback
        rb = client.post(f"/api/v3/soar/runs/{run_id}/rollback", headers=mgr_h)
        assert rb.status_code == 200
        assert rb.json()["status"] == "ROLLED_BACK"


def test_analytics_search_alerts_and_notifications():
    with TestClient(app) as client:
        an = client.get("/api/v3/analytics/overview")
        assert an.status_code == 200
        assert an.json()["real_data_only"] is True
        assert 0 <= an.json()["security_posture_score"] <= 100

        srch = client.get("/api/v3/search?q=paypa1")
        assert srch.status_code == 200
        assert len(srch.json()["threat_intel"]) >= 1

        al = client.get("/api/v3/alerts")
        assert al.status_code == 200
        dedup = client.post("/api/v3/alerts/deduplicate")
        assert dedup.status_code == 200

        notifs = client.get("/api/v3/notifications")
        assert notifs.status_code == 200
        assert "items" in notifs.json()
