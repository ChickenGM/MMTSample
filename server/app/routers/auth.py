"""Auth router: register, login, logout, me, optional TOTP 2FA."""

from __future__ import annotations

import uuid
from datetime import datetime, timezone

import pyotp
from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from server.app.audit import write_audit
from server.app.config import Settings
from server.app.models import Guardian, Household, HouseholdMember
from server.app.security import (
    AuthContext,
    SESSION_COOKIE_NAME,
    check_login_lockout,
    clear_login_failures,
    client_ip_from_request,
    create_server_session,
    dec_col,
    enc_col,
    get_auth_context,
    get_db,
    get_settings_dep,
    hash_password,
    rate_limiter,
    record_login_failure,
    verify_password,
    verify_totp_code,
)

router = APIRouter(prefix="/api/v1/auth", tags=["auth"])


class RegisterIn(BaseModel):
    email: str = Field(min_length=5, max_length=255)
    password: str = Field(min_length=10, max_length=128)
    display_name: str = Field(min_length=1, max_length=120)
    household_name: str = Field(default="Gia đình của tôi", max_length=120)
    timezone: str = Field(default="Asia/Ho_Chi_Minh", max_length=64)


class LoginIn(BaseModel):
    email: str
    password: str
    totp_code: str | None = None


class TotpVerifyIn(BaseModel):
    code: str


@router.post("/register", status_code=status.HTTP_201_CREATED)
def register(
    payload: RegisterIn,
    request: Request,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings_dep),
):
    ip = client_ip_from_request(request)
    if not rate_limiter.check(f"reg:{ip}", limit=10, window_sec=60):
        raise HTTPException(status_code=429, detail="Quá nhiều yêu cầu đăng ký, vui lòng thử lại sau.")

    email_norm = payload.email.strip().lower()
    if db.query(Guardian).filter(Guardian.email == email_norm).first():
        raise HTTPException(status_code=409, detail="Email đã được sử dụng.")

    gid = str(uuid.uuid4())
    hid = str(uuid.uuid4())
    g = Guardian(
        guardian_id=gid,
        email=email_norm,
        display_name=payload.display_name.strip(),
        password_hash=hash_password(payload.password),
        role="parent",
    )
    hh = Household(household_id=hid, name=payload.household_name.strip(), timezone=payload.timezone)
    hm = HouseholdMember(household_id=hid, guardian_id=gid, member_role="owner")
    db.add_all([g, hh])
    db.flush()
    db.add(hm)
    write_audit(
        db, "parent", gid, "REGISTER", "guardian", gid, settings, new_val={"email": email_norm}, ip=ip
    )
    db.commit()
    return {"guardian_id": gid, "household_id": hid, "email": email_norm, "role": "parent"}


@router.post("/login")
def login(
    payload: LoginIn,
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings_dep),
):
    ip = client_ip_from_request(request)
    if not rate_limiter.check(f"login:{ip}", limit=20, window_sec=60):
        raise HTTPException(status_code=429, detail="Quá nhiều lần thử đăng nhập từ IP này.")

    email_norm = payload.email.strip().lower()
    check_login_lockout(db, email_norm, ip)

    g = db.query(Guardian).filter(Guardian.email == email_norm).first()
    if not g or not verify_password(payload.password, g.password_hash):
        record_login_failure(db, email_norm, ip)
        raise HTTPException(status_code=401, detail="Email hoặc mật khẩu không đúng.")

    if g.totp_enabled:
        secret = dec_col(g.totp_secret_enc, settings) or ""
        if not payload.totp_code or not verify_totp_code(secret, payload.totp_code):
            record_login_failure(db, email_norm, ip)
            raise HTTPException(status_code=401, detail="Yêu cầu mã xác thực 2 yếu tố (TOTP) hợp lệ.")

    clear_login_failures(db, email_norm, ip)
    sid, csrf_token, expires_at = create_server_session(db, g.guardian_id, ip, settings)
    write_audit(db, g.role, g.guardian_id, "LOGIN", "session", sid, settings, ip=ip)
    db.commit()

    response.set_cookie(
        key=SESSION_COOKIE_NAME,
        value=sid,
        httponly=True,
        secure=settings.cookie_secure,
        samesite="lax",
        max_age=settings.session_ttl_hours * 3600,
        path="/",
    )
    membership = (
        db.query(HouseholdMember).filter(HouseholdMember.guardian_id == g.guardian_id).first()
    )
    return {
        "guardian_id": g.guardian_id,
        "email": g.email,
        "display_name": g.display_name,
        "role": g.role,
        "household_id": membership.household_id if membership else None,
        "csrf_token": csrf_token,
        "expires_at": expires_at.isoformat(),
    }


@router.post("/logout")
def logout(
    request: Request,
    response: Response,
    ctx: AuthContext = Depends(get_auth_context),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings_dep),
):
    if ctx.session:
        ctx.session.revoked_at = datetime.now(timezone.utc)
        write_audit(
            db, ctx.role, ctx.actor_id, "LOGOUT", "session", ctx.session.session_id,
            settings, ip=client_ip_from_request(request),
        )
        db.commit()
    response.delete_cookie(SESSION_COOKIE_NAME, path="/")
    return {"status": "logged_out"}


@router.get("/me")
def me(ctx: AuthContext = Depends(get_auth_context), db: Session = Depends(get_db)):
    hh = db.query(Household).filter(Household.household_id == ctx.household_id).first()
    return {
        "actor_id": ctx.actor_id,
        "role": ctx.role,
        "household_id": ctx.household_id,
        "household_name": hh.name if hh else None,
        "timezone": hh.timezone if hh else "Asia/Ho_Chi_Minh",
        "display_name": ctx.guardian.display_name if ctx.guardian else "Trẻ em",
        "totp_enabled": ctx.guardian.totp_enabled if ctx.guardian else False,
    }


@router.post("/totp/setup")
def totp_setup(
    ctx: AuthContext = Depends(get_auth_context),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings_dep),
):
    if not ctx.guardian:
        raise HTTPException(status_code=403, detail="Chỉ tài khoản phụ huynh/admin hỗ trợ TOTP")
    secret = pyotp.random_base32()
    ctx.guardian.totp_secret_enc = enc_col(secret, settings)
    ctx.guardian.totp_enabled = False
    db.commit()
    uri = pyotp.TOTP(secret).provisioning_uri(name=ctx.guardian.email, issuer_name="OpenGuard Kids")
    return {"secret": secret, "provisioning_uri": uri}


@router.post("/totp/enable")
def totp_enable(
    payload: TotpVerifyIn,
    ctx: AuthContext = Depends(get_auth_context),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings_dep),
):
    if not ctx.guardian or not ctx.guardian.totp_secret_enc:
        raise HTTPException(status_code=400, detail="Chưa khởi tạo TOTP")
    secret = dec_col(ctx.guardian.totp_secret_enc, settings) or ""
    if not verify_totp_code(secret, payload.code):
        raise HTTPException(status_code=400, detail="Mã TOTP không đúng")
    ctx.guardian.totp_enabled = True
    db.commit()
    return {"totp_enabled": True}
