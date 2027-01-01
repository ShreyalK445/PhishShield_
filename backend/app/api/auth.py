"""Authentication, Session Management & RBAC User Administration API (/api/v3)."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.core.security import (
    LOCKOUT_MINUTES,
    MAX_FAILED_ATTEMPTS,
    generate_session_token,
    hash_password,
    hash_token,
    make_expiry,
    require_auth,
    require_roles,
    sanitize_user,
    verify_password,
)
from app.db.database import get_db
from app.db.models import SessionRecord, UserRecord
from app.services.audit import log_audit_event

router = APIRouter(prefix="/api/v3", tags=["Auth & RBAC (v3)"])


class LoginRequest(BaseModel):
    username: str = Field(..., min_length=2, max_length=64)
    password: str = Field(..., min_length=4, max_length=128)


class ChangePasswordRequest(BaseModel):
    current_password: str = Field(..., min_length=4, max_length=128)
    new_password: str = Field(..., min_length=8, max_length=128)


class CreateUserRequest(BaseModel):
    username: str = Field(..., min_length=3, max_length=64)
    email: str = Field(..., min_length=5, max_length=256)
    full_name: str = Field(default="", max_length=128)
    role: str = Field(default="analyst", pattern="^(admin|analyst|manager|viewer)$")
    password: str = Field(..., min_length=8, max_length=128)


class UpdateUserRequest(BaseModel):
    role: Optional[str] = Field(default=None, pattern="^(admin|analyst|manager|viewer)$")
    is_active: Optional[bool] = None
    unlock: Optional[bool] = None
    full_name: Optional[str] = Field(default=None, max_length=128)


@router.post("/auth/login")
def login(req: LoginRequest, request: Request, db: Session = Depends(get_db)):
    ip = request.client.host if request.client else ""
    user = db.query(UserRecord).filter(UserRecord.username == req.username.strip().lower()).first()
    now = datetime.now(timezone.utc)

    if not user:
        log_audit_event(db, actor=req.username, role="unknown", action="auth.login", status="failed",
                        detail={"reason": "user_not_found"}, ip_address=ip, commit=True)
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid credentials.")

    if not user.is_active:
        log_audit_event(db, actor=user.username, role=user.role, action="auth.login", status="denied",
                        detail={"reason": "account_disabled"}, ip_address=ip, commit=True)
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Account is disabled.")

    if user.locked_until:
        lu = user.locked_until if user.locked_until.tzinfo else user.locked_until.replace(tzinfo=timezone.utc)
        if lu > now:
            log_audit_event(db, actor=user.username, role=user.role, action="auth.login", status="denied",
                            detail={"reason": "account_locked"}, ip_address=ip, commit=True)
            raise HTTPException(status_code=423, detail="Account temporarily locked due to repeated failed attempts.")
        user.locked_until = None
        user.failed_attempts = 0

    if not verify_password(req.password, user.password_hash):
        user.failed_attempts = (user.failed_attempts or 0) + 1
        if user.failed_attempts >= MAX_FAILED_ATTEMPTS:
            user.locked_until = now + timedelta(minutes=LOCKOUT_MINUTES)
        log_audit_event(db, actor=user.username, role=user.role, action="auth.login", status="failed",
                        detail={"failed_attempts": user.failed_attempts}, ip_address=ip)
        db.commit()
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid credentials.")

    user.failed_attempts = 0
    user.locked_until = None
    user.last_login_at = now
    raw_token = generate_session_token()
    exp = make_expiry()
    db.add(SessionRecord(
        user_id=user.id,
        token_hash=hash_token(raw_token),
        ip_address=ip,
        user_agent=(request.headers.get("User-Agent", "") or "")[:250],
        expires_at=exp,
        revoked=False,
    ))
    log_audit_event(db, actor=user.username, role=user.role, action="auth.login", status="success", ip_address=ip)
    db.commit()

    return {
        "access_token": raw_token,
        "token_type": "bearer",
        "expires_at": exp.isoformat(timespec="seconds"),
        "user": sanitize_user(user),
    }


@router.post("/auth/logout")
def logout(request: Request, user: UserRecord = Depends(require_auth), db: Session = Depends(get_db)):
    auth = request.headers.get("Authorization", "")
    token = auth[7:].strip() if auth.lower().startswith("bearer ") else ""
    if token:
        sess = db.query(SessionRecord).filter(SessionRecord.token_hash == hash_token(token)).first()
        if sess:
            sess.revoked = True
    log_audit_event(db, actor=user.username, role=user.role, action="auth.logout", status="success",
                    ip_address=request.client.host if request.client else "")
    db.commit()
    return {"status": "logged_out"}


@router.get("/auth/me")
def get_me(user: UserRecord = Depends(require_auth)):
    return sanitize_user(user)


@router.post("/auth/change-password")
def change_password(req: ChangePasswordRequest, user: UserRecord = Depends(require_auth), db: Session = Depends(get_db)):
    if not verify_password(req.current_password, user.password_hash):
        raise HTTPException(status_code=400, detail="Current password is incorrect.")
    user.password_hash = hash_password(req.new_password)
    log_audit_event(db, actor=user.username, role=user.role, action="auth.password_changed", resource_type="user",
                    resource_id=user.id, status="success")
    db.commit()
    return {"status": "password_updated"}


@router.get("/users")
def list_users(user: UserRecord = Depends(require_roles("admin", "manager")), db: Session = Depends(get_db)):
    rows = db.query(UserRecord).order_by(UserRecord.id.asc()).all()
    return [sanitize_user(r) for r in rows]


@router.post("/users")
def create_user(req: CreateUserRequest, admin: UserRecord = Depends(require_roles("admin")), db: Session = Depends(get_db)):
    uname = req.username.strip().lower()
    email = req.email.strip().lower()
    if db.query(UserRecord).filter((UserRecord.username == uname) | (UserRecord.email == email)).first():
        raise HTTPException(status_code=409, detail="Username or email already exists.")
    rec = UserRecord(
        username=uname,
        email=email,
        full_name=req.full_name.strip(),
        role=req.role,
        password_hash=hash_password(req.password),
        is_active=True,
    )
    db.add(rec)
    db.flush()
    log_audit_event(db, actor=admin.username, role=admin.role, action="user.created", resource_type="user",
                    resource_id=rec.id, detail={"username": uname, "role": req.role})
    db.commit()
    db.refresh(rec)
    return sanitize_user(rec)


@router.patch("/users/{user_id}")
def update_user(
    user_id: int,
    req: UpdateUserRequest,
    admin: UserRecord = Depends(require_roles("admin")),
    db: Session = Depends(get_db),
):
    rec = db.query(UserRecord).filter(UserRecord.id == user_id).first()
    if not rec:
        raise HTTPException(status_code=404, detail="User not found.")
    if req.role is not None:
        rec.role = req.role
    if req.is_active is not None:
        rec.is_active = req.is_active
    if req.full_name is not None:
        rec.full_name = req.full_name.strip()
    if req.unlock:
        rec.failed_attempts = 0
        rec.locked_until = None
    log_audit_event(db, actor=admin.username, role=admin.role, action="user.updated", resource_type="user",
                    resource_id=rec.id, detail=req.model_dump(exclude_none=True))
    db.commit()
    db.refresh(rec)
    return sanitize_user(rec)
