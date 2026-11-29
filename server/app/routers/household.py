"""Household, children, consent, device enrollment, and device management routers."""

from __future__ import annotations

import json
import secrets
import string
import uuid
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel, Field
from sqlalchemy import text
from sqlalchemy.orm import Session

from common.contracts.schemas import PolicyBody
from common.crypto.ed25519 import sign_policy
from server.app.audit import write_audit
from server.app.config import Settings
from server.app.ledger import ensure_daily_grant, household_local_date
from server.app.models import (
    Child,
    Consent,
    Device,
    DeviceToken,
    EnrollmentCode,
    Household,
    Policy,
    PolicyVersion,
)
from server.app.security import (
    AuthContext,
    client_ip_from_request,
    create_access_jwt,
    dec_col,
    enc_col,
    get_db,
    get_settings_dep,
    hash_token,
    rate_limiter,
    require_admin,
    require_parent,
    scoped_child,
    scoped_device,
)

router = APIRouter(prefix="/api/v1", tags=["household"])


class ChildIn(BaseModel):
    display_name: str = Field(min_length=1, max_length=100)
    birth_year: int = Field(ge=2005, le=2025)
    age_profile: str = Field(default="6-11")


class EnrollCodeIn(BaseModel):
    child_id: str
    guardian_consent_accepted: bool = True
    text_version: str = "1.0.0"


class AgentEnrollIn(BaseModel):
    code: str = Field(min_length=8, max_length=12)
    device_fingerprint: str = Field(min_length=8, max_length=256)
    device_name: str = Field(default="Windows PC", max_length=120)
    agent_version: str = Field(default="1.0.0", max_length=32)


def _create_default_policy_for_child(
    db: Session,
    child_id: str,
    created_by: str,
    settings: Settings,
    tz_name: str,
) -> Policy:
    pol_id = str(uuid.uuid4())
    pol = Policy(policy_id=pol_id, child_id=child_id, current_version=1, epoch=1)
    body = PolicyBody(timezone=tz_name, updated_by_name="Mặc định hệ thống")
    body_dict = body.model_dump()
    exp = datetime.now(timezone.utc) + timedelta(days=body.offline_grace_days)
    body_hash, sig_b64 = sign_policy(settings.ed25519_priv_b64, "template", 1, 1, exp, body_dict)
    pv = PolicyVersion(
        policy_version_id=str(uuid.uuid4()),
        policy_id=pol_id,
        version=1,
        body_json=json.dumps(body_dict, ensure_ascii=False),
        body_sha256=body_hash,
        signature=sig_b64.encode("ascii"),
        expires_at=exp,
        change_summary="Khởi tạo chính sách mặc định cho trẻ 6-11 tuổi",
        created_by=created_by,
    )
    db.add(pol)
    db.flush()
    db.add(pv)
    db.flush()
    ensure_daily_grant(db, child_id, household_local_date(tz_name), body, pv.policy_version_id)
    return pol


@router.get("/children")
def list_children(
    ctx: AuthContext = Depends(require_parent),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings_dep),
):
    rows = (
        db.query(Child)
        .filter(Child.household_id == ctx.household_id, Child.deleted_at.is_(None))
        .order_by(Child.created_at.asc())
        .all()
    )
    result = []
    for c in rows:
        consents = db.query(Consent).filter(Consent.child_id == c.child_id).all()
        result.append(
            {
                "child_id": c.child_id,
                "display_name": dec_col(c.display_name_enc, settings),
                "birth_year": c.birth_year,
                "age_profile": c.age_profile,
                "guardian_consented": any(x.kind == "GUARDIAN" for x in consents),
                "child_consented": any(x.kind == "CHILD" for x in consents),
            }
        )
    return {"items": result}


@router.post("/children", status_code=status.HTTP_201_CREATED)
def create_child(
    payload: ChildIn,
    request: Request,
    ctx: AuthContext = Depends(require_parent),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings_dep),
):
    cid = str(uuid.uuid4())
    hh = db.query(Household).filter(Household.household_id == ctx.household_id).first()
    tz_name = hh.timezone if hh else "Asia/Ho_Chi_Minh"
    c = Child(
        child_id=cid,
        household_id=ctx.household_id,
        display_name_enc=enc_col(payload.display_name.strip(), settings) or "",
        birth_year=payload.birth_year,
        age_profile=payload.age_profile,
    )
    db.add(c)
    db.flush()
    _create_default_policy_for_child(db, cid, ctx.actor_id, settings, tz_name)
    write_audit(
        db,
        ctx.role,
        ctx.actor_id,
        "CREATE_CHILD",
        "child",
        cid,
        settings,
        child_id=cid,
        new_val={"birth_year": payload.birth_year, "age_profile": payload.age_profile},
        ip=client_ip_from_request(request),
    )
    db.commit()
    return {
        "child_id": cid,
        "display_name": payload.display_name.strip(),
        "birth_year": payload.birth_year,
        "age_profile": payload.age_profile,
    }


@router.post("/devices/enroll-code", status_code=status.HTTP_201_CREATED)
def create_enroll_code(
    payload: EnrollCodeIn,
    request: Request,
    ctx: AuthContext = Depends(require_parent),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings_dep),
):
    if not payload.guardian_consent_accepted:
        raise HTTPException(
            status_code=400, detail="Cần sự đồng ý của cha/mẹ theo Nghị định 13/2023 để ghép đôi."
        )
    child = scoped_child(db, ctx, payload.child_id)
    alphabet = string.ascii_uppercase + string.digits
    raw_code = "".join(secrets.choice(alphabet) for _ in range(8))
    now = datetime.now(timezone.utc)
    expires_at = now + timedelta(minutes=10)

    ec = EnrollmentCode(
        code_hash=hash_token(raw_code),
        household_id=ctx.household_id,
        child_id=child.child_id,
        created_by=ctx.actor_id,
        expires_at=expires_at,
    )
    consent = Consent(
        consent_id=str(uuid.uuid4()),
        child_id=child.child_id,
        guardian_id=ctx.actor_id,
        kind="GUARDIAN",
        text_version=payload.text_version,
        granted_at=now,
    )
    db.add_all([ec, consent])
    write_audit(
        db,
        ctx.role,
        ctx.actor_id,
        "CREATE_ENROLL_CODE",
        "enrollment_code",
        ec.code_hash[:12],
        settings,
        child_id=child.child_id,
        new_val={"consent_text_version": payload.text_version},
        ip=client_ip_from_request(request),
    )
    db.commit()
    return {"code": raw_code, "expires_at": expires_at.isoformat(), "child_id": child.child_id}


@router.post("/enroll")
def agent_enroll(
    payload: AgentEnrollIn,
    request: Request,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings_dep),
):
    ip = client_ip_from_request(request)
    if not rate_limiter.check(f"enroll:{ip}", limit=10, window_sec=60):
        raise HTTPException(status_code=429, detail="Quá nhiều yêu cầu ghép đôi.")

    code_norm = payload.code.strip().upper()
    code_h = hash_token(code_norm)
    now = datetime.now(timezone.utc)
    ec = db.query(EnrollmentCode).filter(EnrollmentCode.code_hash == code_h).first()
    if not ec:
        raise HTTPException(status_code=404, detail="Mã ghép đôi không hợp lệ.")
    exp = ec.expires_at if ec.expires_at.tzinfo else ec.expires_at.replace(tzinfo=timezone.utc)
    if exp <= now:
        raise HTTPException(status_code=410, detail="Mã ghép đôi đã hết hạn (quá 10 phút).")

    dev_id = str(uuid.uuid4())
    fp_hash = hash_token(payload.device_fingerprint)

    # Atomic single-use claim preventing race conditions (TB-49); expiry already verified above
    res = db.execute(
        text(
            """
            UPDATE enrollment_code
            SET used_at = :used_at, used_by_device = :dev_id
            WHERE code_hash = :code_hash AND used_at IS NULL
            """
        ),
        {"used_at": now.strftime("%Y-%m-%d %H:%M:%S.%f"), "dev_id": dev_id, "code_hash": code_h},
    )
    if res.rowcount != 1:
        db.rollback()
        raise HTTPException(status_code=410, detail="Mã ghép đôi đã được sử dụng hoặc hết hạn.")

    existing = db.query(Device).filter(Device.fingerprint_hash == fp_hash).first()
    if existing:
        existing.household_id = ec.household_id
        existing.default_child_id = ec.child_id
        existing.name = payload.device_name
        existing.agent_version = payload.agent_version
        existing.status = "ACTIVE"
        existing.last_seen_at = now
        dev_id = existing.device_id
    else:
        dev = Device(
            device_id=dev_id,
            household_id=ec.household_id,
            default_child_id=ec.child_id,
            fingerprint_hash=fp_hash,
            name=payload.device_name,
            agent_version=payload.agent_version,
            status="ACTIVE",
            enrolled_at=now,
            last_seen_at=now,
        )
        db.add(dev)

    refresh_raw = secrets.token_urlsafe(40)
    dtok = DeviceToken(
        token_id=str(uuid.uuid4()),
        device_id=dev_id,
        family_id=str(uuid.uuid4()),
        refresh_hash=hash_token(refresh_raw),
        expires_at=now + timedelta(days=settings.refresh_token_ttl_days),
    )
    db.add(dtok)
    access_tok = create_access_jwt(
        dev_id, "device", ec.household_id, settings, ttl_minutes=settings.access_token_ttl_min
    )
    write_audit(
        db, "device", dev_id, "ENROLL_DEVICE", "device", dev_id, settings, child_id=ec.child_id, ip=ip
    )
    db.commit()
    return {
        "device_id": dev_id,
        "child_id": ec.child_id,
        "household_id": ec.household_id,
        "access_token": access_tok,
        "refresh_token": refresh_raw,
        "expires_in_sec": settings.access_token_ttl_min * 60,
        "server_ed25519_pub": settings.ed25519_pub_b64,
    }


@router.get("/devices")
def list_devices(ctx: AuthContext = Depends(require_parent), db: Session = Depends(get_db)):
    rows = db.query(Device).filter(Device.household_id == ctx.household_id).all()
    return {
        "items": [
            {
                "device_id": d.device_id,
                "name": d.name,
                "child_id": d.default_child_id,
                "status": d.status,
                "agent_version": d.agent_version,
                "enrolled_at": d.enrolled_at.isoformat() if d.enrolled_at else None,
                "last_seen_at": d.last_seen_at.isoformat() if d.last_seen_at else None,
            }
            for d in rows
        ]
    }


@router.post("/devices/{device_id}/revoke")
def revoke_device(
    device_id: str,
    request: Request,
    ctx: AuthContext = Depends(require_parent),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings_dep),
):
    dev = scoped_device(db, ctx, device_id)
    now = datetime.now(timezone.utc)
    dev.status = "REVOKED"
    db.query(DeviceToken).filter(
        DeviceToken.device_id == dev.device_id, DeviceToken.revoked_at.is_(None)
    ).update({"revoked_at": now})
    write_audit(
        db,
        ctx.role,
        ctx.actor_id,
        "REVOKE_DEVICE",
        "device",
        dev.device_id,
        settings,
        child_id=dev.default_child_id,
        ip=client_ip_from_request(request),
    )
    db.commit()
    return {"device_id": dev.device_id, "status": "REVOKED"}


@router.get("/admin/metrics")
def admin_operational_metrics(ctx: AuthContext = Depends(require_admin), db: Session = Depends(get_db)):
    """Admin role can see aggregate system health ONLY, never child usage/reports."""
    return {
        "total_households": db.query(Household).count(),
        "total_devices": db.query(Device).count(),
        "active_devices": db.query(Device).filter(Device.status == "ACTIVE").count(),
    }
