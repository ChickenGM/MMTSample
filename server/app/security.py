"""Authentication, session management, CSRF, RBAC/IDOR guards, rate limiting, and encryption."""

from __future__ import annotations

import hashlib
import hmac
import secrets
import time
from collections import defaultdict, deque
from datetime import datetime, timedelta, timezone
from typing import Any

import jwt
import pyotp
from fastapi import Cookie, Depends, Header, HTTPException, Request, status
from sqlalchemy.orm import Session

from common.crypto.aes import decrypt_field, encrypt_field, normalize_aes_key
from common.crypto.passwords import hash_password, verify_password
from server.app.config import Settings
from server.app.models import Child, Device, Guardian, HouseholdMember, LoginAttemptLock, SessionModel

SESSION_COOKIE_NAME = "ogk_session"
CSRF_HEADER_NAME = "X-CSRF-Token"


class SlidingRateLimiter:
    """Thread-safe/async-friendly in-memory sliding window rate limiter."""

    def __init__(self) -> None:
        self._buckets: dict[str, deque[float]] = defaultdict(deque)

    def check(self, key: str, limit: int, window_sec: int) -> bool:
        now = time.monotonic()
        dq = self._buckets[key]
        cutoff = now - window_sec
        while dq and dq[0] < cutoff:
            dq.popleft()
        if len(dq) >= limit:
            return False
        dq.append(now)
        return True

    def clear(self) -> None:
        self._buckets.clear()


rate_limiter = SlidingRateLimiter()


def hash_token(raw: str) -> str:
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def client_ip_from_request(request: Request | None) -> str:
    if request is None:
        return "127.0.0.1"
    fwd = request.headers.get("X-Forwarded-For")
    if fwd:
        return fwd.split(",")[0].strip()
    if request.client:
        return request.client.host
    return "127.0.0.1"


def check_login_lockout(db: Session, email: str, ip: str) -> None:
    ip_h = hash_token(ip)
    row = (
        db.query(LoginAttemptLock)
        .filter(LoginAttemptLock.email == email, LoginAttemptLock.ip_hash == ip_h)
        .first()
    )
    if row and row.locked_until:
        locked_until = row.locked_until
        if locked_until.tzinfo is None:
            locked_until = locked_until.replace(tzinfo=timezone.utc)
        if locked_until > datetime.now(timezone.utc):
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Tài khoản tạm khóa 15 phút do nhập sai quá 5 lần.",
            )


def record_login_failure(db: Session, email: str, ip: str) -> None:
    ip_h = hash_token(ip)
    now = datetime.now(timezone.utc)
    row = (
        db.query(LoginAttemptLock)
        .filter(LoginAttemptLock.email == email, LoginAttemptLock.ip_hash == ip_h)
        .first()
    )
    if not row:
        row = LoginAttemptLock(email=email, ip_hash=ip_h, failed_count=1, updated_at=now)
        db.add(row)
    else:
        row.failed_count += 1
        row.updated_at = now
        if row.failed_count >= 5:
            row.locked_until = now + timedelta(minutes=15)
    db.commit()


def clear_login_failures(db: Session, email: str, ip: str) -> None:
    ip_h = hash_token(ip)
    row = (
        db.query(LoginAttemptLock)
        .filter(LoginAttemptLock.email == email, LoginAttemptLock.ip_hash == ip_h)
        .first()
    )
    if row:
        row.failed_count = 0
        row.locked_until = None
        db.commit()


def create_server_session(
    db: Session,
    guardian_id: str,
    ip: str,
    settings: Settings,
) -> tuple[str, str, datetime]:
    """Create server-side session and return (session_id, csrf_token, expires_at)."""
    sid = secrets.token_urlsafe(32)
    csrf_token = secrets.token_urlsafe(24)
    now = datetime.now(timezone.utc)
    expires_at = now + timedelta(hours=settings.session_ttl_hours)
    sess = SessionModel(
        session_id=sid,
        guardian_id=guardian_id,
        csrf_hash=hash_token(csrf_token),
        ip_enc=encrypt_field(ip, normalize_aes_key(settings.enc_key)),
        expires_at=expires_at,
        created_at=now,
    )
    db.add(sess)
    db.commit()
    return sid, csrf_token, expires_at


def create_access_jwt(
    subject_id: str,
    role: str,
    household_id: str,
    settings: Settings,
    ttl_minutes: int = 15,
    extra: dict[str, Any] | None = None,
) -> str:
    now = datetime.now(timezone.utc)
    payload: dict[str, Any] = {
        "sub": subject_id,
        "role": role,
        "hid": household_id,
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(minutes=ttl_minutes)).timestamp()),
    }
    if extra:
        payload.update(extra)
    return jwt.encode(payload, settings.jwt_secret, algorithm="HS256")


def decode_access_jwt(token: str, settings: Settings) -> dict[str, Any]:
    try:
        return jwt.decode(token, settings.jwt_secret, algorithms=["HS256"])
    except jwt.PyJWTError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED, detail="Token không hợp lệ hoặc đã hết hạn"
        ) from exc


def get_db_dep(request: Request) -> Session:
    return request.app.state.session_factory()


def get_db(request: Request):
    db = request.app.state.session_factory()
    try:
        yield db
    finally:
        db.close()


def get_settings_dep(request: Request) -> Settings:
    return request.app.state.settings


class AuthContext:
    def __init__(
        self,
        role: str,
        actor_id: str,
        household_id: str,
        guardian: Guardian | None = None,
        child_id: str | None = None,
        session: SessionModel | None = None,
    ) -> None:
        self.role = role  # parent | child-view | admin
        self.actor_id = actor_id
        self.household_id = household_id
        self.guardian = guardian
        self.child_id = child_id
        self.session = session


def get_auth_context(
    request: Request,
    db: Session = Depends(get_db),
    ogk_session: str | None = Cookie(default=None, alias=SESSION_COOKIE_NAME),
    authorization: str | None = Header(default=None),
    x_csrf_token: str | None = Header(default=None, alias=CSRF_HEADER_NAME),
) -> AuthContext:
    settings: Settings = request.app.state.settings

    # 1. Child-view Bearer token (for child-view read access only)
    if authorization and authorization.startswith("Bearer "):
        token = authorization.split(" ", 1)[1].strip()
        claims = decode_access_jwt(token, settings)
        if claims.get("role") == "child-view":
            return AuthContext(
                role="child-view",
                actor_id=claims["sub"],
                household_id=claims["hid"],
                child_id=claims.get("child_id"),
            )

    # 2. Guardian/Admin cookie session
    if not ogk_session:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Chưa đăng nhập")
    sess = (
        db.query(SessionModel)
        .filter(SessionModel.session_id == ogk_session, SessionModel.revoked_at.is_(None))
        .first()
    )
    if not sess:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Phiên đã hết hạn hoặc bị hủy")

    exp = sess.expires_at
    if exp.tzinfo is None:
        exp = exp.replace(tzinfo=timezone.utc)
    if exp <= datetime.now(timezone.utc):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Phiên đăng nhập đã hết hạn")

    # Enforce CSRF for every state-changing method when authenticated via cookie
    if request.method in {"POST", "PUT", "PATCH", "DELETE"}:
        if not x_csrf_token or not hmac.compare_digest(hash_token(x_csrf_token), sess.csrf_hash):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Thiếu hoặc sai CSRF token")

    guardian = db.query(Guardian).filter(Guardian.guardian_id == sess.guardian_id).first()
    if not guardian:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Tài khoản không tồn tại")

    membership = (
        db.query(HouseholdMember)
        .filter(HouseholdMember.guardian_id == guardian.guardian_id)
        .first()
    )
    hid = membership.household_id if membership else ""
    return AuthContext(
        role=guardian.role,
        actor_id=guardian.guardian_id,
        household_id=hid,
        guardian=guardian,
        session=sess,
    )


def require_parent(ctx: AuthContext = Depends(get_auth_context)) -> AuthContext:
    if ctx.role != "parent":
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Chỉ phụ huynh mới có quyền thực hiện")
    return ctx


def require_parent_or_child(ctx: AuthContext = Depends(get_auth_context)) -> AuthContext:
    if ctx.role not in {"parent", "child-view"}:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Tài khoản admin không được phép xem dữ liệu cá nhân của trẻ",
        )
    return ctx


def require_admin(ctx: AuthContext = Depends(get_auth_context)) -> AuthContext:
    if ctx.role != "admin":
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Yêu cầu quyền admin")
    return ctx


def get_device_auth(
    request: Request,
    db: Session = Depends(get_db),
    authorization: str | None = Header(default=None),
) -> Device:
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Thiếu device token")
    settings: Settings = request.app.state.settings
    claims = decode_access_jwt(authorization.split(" ", 1)[1].strip(), settings)
    if claims.get("role") != "device":
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Token không phải của thiết bị")
    dev = db.query(Device).filter(Device.device_id == claims["sub"]).first()
    if not dev or dev.status != "ACTIVE":
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Thiết bị đã bị thu hồi")
    return dev


def scoped_child(db: Session, ctx: AuthContext, child_id: str) -> Child:
    """Query-level ownership check preventing horizontal & vertical IDOR."""
    if ctx.role == "child-view" and ctx.child_id != child_id:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Không tìm thấy hồ sơ trẻ")
    if ctx.role == "admin":
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Admin không được đọc dữ liệu trẻ")
    child = (
        db.query(Child)
        .filter(Child.child_id == child_id, Child.household_id == ctx.household_id, Child.deleted_at.is_(None))
        .first()
    )
    if not child:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Không tìm thấy hồ sơ trẻ")
    return child


def scoped_device(db: Session, ctx: AuthContext, device_id: str) -> Device:
    if ctx.role != "parent":
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Không có quyền truy cập thiết bị")
    dev = (
        db.query(Device)
        .filter(Device.device_id == device_id, Device.household_id == ctx.household_id)
        .first()
    )
    if not dev:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Không tìm thấy thiết bị")
    return dev


def verify_totp_code(secret_b32: str, code: str) -> bool:
    return pyotp.TOTP(secret_b32).verify(code.strip(), valid_window=1)


def enc_col(value: str | None, settings: Settings) -> str | None:
    return encrypt_field(value, normalize_aes_key(settings.enc_key))


def dec_col(value: str | None, settings: Settings) -> str | None:
    return decrypt_field(value, normalize_aes_key(settings.enc_key))


__all__ = [
    "AuthContext",
    "CSRF_HEADER_NAME",
    "SESSION_COOKIE_NAME",
    "check_login_lockout",
    "clear_login_failures",
    "client_ip_from_request",
    "create_access_jwt",
    "create_server_session",
    "dec_col",
    "decode_access_jwt",
    "enc_col",
    "get_auth_context",
    "get_db",
    "get_device_auth",
    "get_settings_dep",
    "hash_password",
    "hash_token",
    "rate_limiter",
    "record_login_failure",
    "require_admin",
    "require_parent",
    "require_parent_or_child",
    "scoped_child",
    "scoped_device",
    "verify_password",
    "verify_totp_code",
]
