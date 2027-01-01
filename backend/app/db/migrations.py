"""Non-destructive, idempotent SQLite schema migrations & seed data for PhishShield 3.0."""
from __future__ import annotations

import json
import os
from datetime import datetime, timedelta, timezone

from sqlalchemy import text
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session

from app.core.security import hash_password
from app.db.models import (
    NotificationRecord,
    SchemaMigrationRecord,
    ThreatIntelRecord,
    UserRecord,
)


def _table_columns(conn, table_name: str) -> set[str]:
    rows = conn.execute(text(f"PRAGMA table_info({table_name})")).fetchall()
    return {row[1] for row in rows}


def run_migrations(engine: Engine) -> None:
    """Apply safe, additive schema migrations without dropping existing data."""
    with engine.begin() as conn:
        applied = {
            r[0]
            for r in conn.execute(text("SELECT version FROM schema_migrations")).fetchall()
        }

        # Migration 3.0.1: Add alert lifecycle/dedup/assignment columns to existing alerts table
        if "3.0.1_alert_management_cols" not in applied:
            cols = _table_columns(conn, "alerts")
            additions = [
                ("status", "VARCHAR(32) DEFAULT 'NEW'"),
                ("assignee", "VARCHAR(128) DEFAULT 'unassigned'"),
                ("dedup_key", "VARCHAR(256) DEFAULT ''"),
                ("occurrence_count", "INTEGER DEFAULT 1"),
            ]
            for col_name, col_def in additions:
                if col_name not in cols:
                    conn.execute(text(f"ALTER TABLE alerts ADD COLUMN {col_name} {col_def}"))
            conn.execute(
                text("INSERT INTO schema_migrations (version, description, applied_at) VALUES (:v, :d, :t)"),
                {
                    "v": "3.0.1_alert_management_cols",
                    "d": "Add lifecycle status, assignee, dedup_key, occurrence_count to alerts",
                    "t": datetime.now(timezone.utc).isoformat(),
                },
            )

        # Migration 3.0.2: Add assignee & sla_due_at to existing incidents table
        if "3.0.2_incident_sla_cols" not in applied:
            cols = _table_columns(conn, "incidents")
            additions = [
                ("assignee", "VARCHAR(128) DEFAULT 'unassigned'"),
                ("sla_due_at", "VARCHAR(64) DEFAULT ''"),
            ]
            for col_name, col_def in additions:
                if col_name not in cols:
                    conn.execute(text(f"ALTER TABLE incidents ADD COLUMN {col_name} {col_def}"))
            conn.execute(
                text("INSERT INTO schema_migrations (version, description, applied_at) VALUES (:v, :d, :t)"),
                {
                    "v": "3.0.2_incident_sla_cols",
                    "d": "Add assignee and sla_due_at to incidents",
                    "t": datetime.now(timezone.utc).isoformat(),
                },
            )


def seed_enterprise_defaults(db: Session) -> None:
    """Seed default RBAC users and offline threat-intel feed entries if absent."""
    default_users = [
        ("admin", "admin@fwzero.local", "Elena Vance", "admin", os.getenv("FZ_ADMIN_PASSWORD", "Admin@FWZero3!")),
        ("analyst", "analyst@fwzero.local", "Aarav Sharma", "analyst", os.getenv("FZ_ANALYST_PASSWORD", "Analyst@FWZero3!")),
        ("manager", "manager@fwzero.local", "Priya Nair", "manager", os.getenv("FZ_MANAGER_PASSWORD", "Manager@FWZero3!")),
        ("viewer", "viewer@fwzero.local", "Samir Patel", "viewer", os.getenv("FZ_VIEWER_PASSWORD", "Viewer@FWZero3!")),
    ]
    created_users = 0
    for uname, email, full_name, role, pwd in default_users:
        exists = db.query(UserRecord).filter(UserRecord.username == uname).first()
        if not exists:
            db.add(UserRecord(
                username=uname,
                email=email,
                full_name=full_name,
                role=role,
                password_hash=hash_password(pwd),
                is_active=True,
            ))
            created_users += 1

    if db.query(ThreatIntelRecord).count() == 0:
        seed_iocs = [
            ("paypa1.com", "domain", "malicious", 0.96, "FZ-Local-Offline-Feed", ["typosquat", "credential-harvest"], "Known PayPal lookalike domain used in phishing lures."),
            ("secure-kyc-verify.tk", "domain", "malicious", 0.94, "FZ-Local-Offline-Feed", ["quishing", "kyc", "disposable-tld"], "High-risk disposable TLD observed in QR phishing fixtures."),
            ("login-hdfc-update.xyz", "domain", "malicious", 0.92, "FZ-Local-Offline-Feed", ["banking", "india-targeted"], "Simulated banking credential-harvest indicator."),
            ("bit.ly", "domain", "suspicious", 0.62, "FZ-Local-Offline-Feed", ["url-shortener"], "URL shortener commonly abused to conceal final phishing destinations."),
            ("185.220.101.45", "ip", "suspicious", 0.78, "FZ-Local-Offline-Feed", ["exit-node", "anomalous-login"], "Suspicious anonymization exit IP in local offline TI dataset."),
            ("docs.python.org", "domain", "benign", 0.99, "FZ-Local-Offline-Feed", ["allowlist-ref", "documentation"], "Trusted developer documentation domain."),
            ("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", "sha256", "benign", 0.99, "FZ-Local-Offline-Feed", ["empty-file"], "SHA-256 hash of empty byte sequence (reference benign entry)."),
        ]
        now = datetime.now(timezone.utc)
        for idx, (val, itype, rep, conf, src, tags, desc) in enumerate(seed_iocs):
            db.add(ThreatIntelRecord(
                ioc_value=val.lower(),
                ioc_type=itype,
                reputation=rep,
                confidence=conf,
                source=src,
                tags_json=json.dumps(tags),
                description=desc,
                first_seen=now - timedelta(days=idx + 1),
                last_seen=now,
            ))

    if db.query(NotificationRecord).count() == 0:
        db.add(NotificationRecord(
            target_role="all",
            title="PhishShield 3.0 Online",
            body="Enterprise RBAC, Threat Intelligence, Digital Forensics Vault, Cases, and SOAR Automation are initialized in Inert Safety Mode.",
            category="security",
            severity="LOW",
            link_page="dashboard",
            is_read=False,
        ))

    if created_users > 0 or db.dirty or db.new:
        db.commit()
