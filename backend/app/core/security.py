"""Authentication, Password Hashing, Session Tokens & RBAC helpers."""
from __future__ import annotations

import hashlib
import hmac
import secrets
from datetime import datetime, timedelta, timezone
from typing import Callable, Optional

from fastapi import Depends, HTTPException, Request, status
from sqlalchemy.orm import Session

from app.db.database import get_db
from app.db.models import SessionRecord, UserRecord

MAX_FAILED_ATTEMPTS = 5
LOCKOUT_MINUTES = 15
SESSION_TTL_HOURS = 8
PBKDF2_ITERATIONS = 260_000

ROLE_PERMISSIONS = {
    "admin": ["*"],
    "manager": [
        "read", "ingest", "triage", "cases:write", "incidents:write",
        "evidence:write", "ti:write", "soar:approve", "audit:read", "users:read",
    ],
    "analyst": [
        "read", "ingest", "triage", "cases:write", "incidents:write",
        "evidence:write", "ti:write", "soar:simulate",
    ],
    "viewer": ["read"],
}


def hash_password(password: str) -> str:
    salt = secrets.token_hex(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), PBKDF2_ITERATIONS)
    return f"pbkdf2_sha256${PBKDF2_ITERATIONS}${salt}${dk.hex()}"


def verify_password(password: str, stored_hash: str) -> bool:
    try:
        alg, iters_s, salt, expected_hex = stored_hash.split("$", 3)
        if alg != "pbkdf2_sha256":
            return False
        dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), int(iters_s))
        return hmac.compare_digest(dk.hex(), expected_hex)
    except Exception:
        return False


def generate_session_token() -> str:
    return secrets.token_urlsafe(32)


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def _extract_bearer(request: Request) -> Optional[str]:
    auth = request.headers.get("Authorization", "")
    if auth.lower().startswith("bearer "):
        return auth[7:].strip()
    return None


def _resolve_user_from_token(db: Session, token: Optional[str]) -> Optional[UserRecord]:
    if not token:
        return None
    th = hash_token(token)
    sess = db.query(SessionRecord).filter(SessionRecord.token_hash == th, SessionRecord.revoked == False).first()  # noqa: E712
    if not sess:
        return None
    exp = sess.expires_at
    if exp.tzinfo is None:
        exp = exp.replace(tzinfo=timezone.utc)
    if exp < datetime.now(timezone.utc):
        return None
    user = db.query(UserRecord).filter(UserRecord.id == sess.user_id, UserRecord.is_active == True).first()  # noqa: E712
    return user


def optional_auth(request: Request, db: Session = Depends(get_db)) -> Optional[UserRecord]:
    return _resolve_user_from_token(db, _extract_bearer(request))


def require_auth(request: Request, db: Session = Depends(get_db)) -> UserRecord:
    user = _resolve_user_from_token(db, _extract_bearer(request))
    if not user:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required. Provide a valid Bearer token.",
            headers={"WWW-Authenticate": "Bearer"},
        )
    return user


def require_roles(*allowed_roles: str) -> Callable:
    def _dep(user: UserRecord = Depends(require_auth)) -> UserRecord:
        if user.role not in allowed_roles and user.role != "admin":
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Role '{user.role}' lacks permission. Required: {', '.join(allowed_roles)}.",
            )
        return user
    return _dep


def make_expiry() -> datetime:
    return datetime.now(timezone.utc) + timedelta(hours=SESSION_TTL_HOURS)


def sanitize_user(user: UserRecord) -> dict:
    return {
        "id": user.id,
        "username": user.username,
        "email": user.email,
        "full_name": user.full_name,
        "role": user.role,
        "permissions": ROLE_PERMISSIONS.get(user.role, ["read"]),
        "is_active": user.is_active,
        "failed_attempts": user.failed_attempts,
        "locked_until": user.locked_until.isoformat(timespec="seconds") if user.locked_until else None,
        "last_login_at": user.last_login_at.isoformat(timespec="seconds") if user.last_login_at else None,
        "created_at": user.created_at.isoformat(timespec="seconds") if user.created_at else "",
    }
