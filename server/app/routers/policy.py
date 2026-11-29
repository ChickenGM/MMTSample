"""Policy management (versioned, ETag/If-Match, Ed25519 signed) and child-view tokens."""

from __future__ import annotations

import json
import uuid
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, Header, HTTPException, Request, Response
from pydantic import BaseModel
from sqlalchemy.orm import Session

from common.contracts.schemas import PolicyBody
from common.crypto.ed25519 import sign_policy
from server.app.audit import write_audit
from server.app.config import Settings
from server.app.ledger import household_local_date, record_ledger_entry
from server.app.models import Device, Household, Policy, PolicyVersion
from server.app.security import (
    AuthContext,
    client_ip_from_request,
    create_access_jwt,
    get_db,
    get_device_auth,
    get_settings_dep,
    require_parent,
    require_parent_or_child,
    scoped_child,
)
from server.app.ws_hub import create_command, serialize_command, ws_hub

router = APIRouter(prefix="/api/v1", tags=["policy"])


class PolicyUpdateIn(BaseModel):
    body: PolicyBody
    change_summary: str = "Cập nhật chính sách"


@router.get("/children/{child_id}/policy")
def get_child_policy(
    child_id: str,
    response: Response,
    ctx: AuthContext = Depends(require_parent_or_child),
    db: Session = Depends(get_db),
):
    scoped_child(db, ctx, child_id)
    pol = db.query(Policy).filter(Policy.child_id == child_id).first()
    if not pol:
        raise HTTPException(status_code=404, detail="Chưa có chính sách")
    pv = (
        db.query(PolicyVersion)
        .filter(PolicyVersion.policy_id == pol.policy_id, PolicyVersion.version == pol.current_version)
        .first()
    )
    history = (
        db.query(PolicyVersion)
        .filter(PolicyVersion.policy_id == pol.policy_id)
        .order_by(PolicyVersion.version.desc())
        .limit(15)
        .all()
    )
    response.headers["ETag"] = f'"{pol.current_version}"'
    return {
        "policy_id": pol.policy_id,
        "child_id": child_id,
        "epoch": pol.epoch,
        "version": pol.current_version,
        "body": json.loads(pv.body_json) if pv else {},
        "history": [
            {
                "version": h.version,
                "change_summary": h.change_summary,
                "created_at": h.created_at.isoformat() if h.created_at else None,
            }
            for h in history
        ],
    }


@router.put("/children/{child_id}/policy")
async def update_child_policy(
    child_id: str,
    payload: PolicyUpdateIn,
    request: Request,
    response: Response,
    if_match: str | None = Header(default=None, alias="If-Match"),
    ctx: AuthContext = Depends(require_parent),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings_dep),
):
    scoped_child(db, ctx, child_id)
    pol = db.query(Policy).filter(Policy.child_id == child_id).first()
    if not pol:
        raise HTTPException(status_code=404, detail="Chưa có chính sách")

    if if_match is not None:
        expected_v = if_match.strip().strip('"').removeprefix("W/").strip('"')
        if str(pol.current_version) != expected_v:
            raise HTTPException(
                status_code=409,
                detail=f"Xung đột phiên bản chính sách (hiện tại v{pol.current_version}, gửi lên v{expected_v}).",
            )

    prev_pv = (
        db.query(PolicyVersion)
        .filter(PolicyVersion.policy_id == pol.policy_id, PolicyVersion.version == pol.current_version)
        .first()
    )
    old_body = PolicyBody.model_validate(json.loads(prev_pv.body_json)) if prev_pv else PolicyBody()
    new_body = payload.body
    if not new_body.updated_by_name or new_body.updated_by_name == "Phụ huynh":
        if ctx.guardian:
            new_body.updated_by_name = ctx.guardian.display_name

    new_ver = pol.current_version + 1
    body_dict = new_body.model_dump()
    exp = datetime.now(timezone.utc) + timedelta(days=new_body.offline_grace_days)
    body_hash, sig_b64 = sign_policy(
        settings.ed25519_priv_b64, "child:" + child_id, pol.epoch, new_ver, exp, body_dict
    )
    pv_id = str(uuid.uuid4())
    pv = PolicyVersion(
        policy_version_id=pv_id,
        policy_id=pol.policy_id,
        version=new_ver,
        body_json=json.dumps(body_dict, ensure_ascii=False),
        body_sha256=body_hash,
        signature=sig_b64.encode("ascii"),
        expires_at=exp,
        change_summary=payload.change_summary,
        created_by=ctx.actor_id,
    )
    pol.current_version = new_ver
    pol.updated_at = datetime.now(timezone.utc)
    db.add(pv)

    # Adjust today's ledger if weekday/weekend quota changed
    hh = db.query(Household).filter(Household.household_id == ctx.household_id).first()
    tz_name = new_body.timezone or (hh.timezone if hh else "Asia/Ho_Chi_Minh")
    ldate = household_local_date(tz_name)
    is_weekend = ldate.weekday() >= 5
    old_sec = (old_body.weekend_quota_min if is_weekend else old_body.weekday_quota_min) * 60
    new_sec = (new_body.weekend_quota_min if is_weekend else new_body.weekday_quota_min) * 60
    if new_sec != old_sec:
        record_ledger_entry(
            db,
            child_id=child_id,
            local_date=ldate,
            bucket="TOTAL",
            entry_type="GRANT_ADJUST",
            delta_sec=new_sec - old_sec,
            source_type="policy_version",
            source_id=pv_id,
            idempotency_key=f"adj:{pv_id}:{ldate.isoformat()}:TOTAL",
            actor_type="parent",
            actor_id=ctx.actor_id,
            note=f"Điều chỉnh hạn mức ngày từ {old_sec // 60}p sang {new_sec // 60}p",
        )

    write_audit(
        db,
        ctx.role,
        ctx.actor_id,
        "UPDATE_POLICY",
        "policy",
        pol.policy_id,
        settings,
        child_id=child_id,
        old_val={
            "version": new_ver - 1,
            "weekday_quota_min": old_body.weekday_quota_min,
            "weekend_quota_min": old_body.weekend_quota_min,
        },
        new_val={
            "version": new_ver,
            "weekday_quota_min": new_body.weekday_quota_min,
            "weekend_quota_min": new_body.weekend_quota_min,
            "summary": payload.change_summary,
        },
        ip=client_ip_from_request(request),
    )
    db.commit()

    # Push POLICY_CHANGED via WebSocket to every active device of this child (<60s SLA)
    devs = (
        db.query(Device)
        .filter(Device.default_child_id == child_id, Device.status == "ACTIVE")
        .all()
    )
    for d in devs:
        cmd = create_command(
            db,
            d.device_id,
            "POLICY_CHANGED",
            {"policy_version": new_ver, "reason": payload.change_summary},
            ctx.actor_id,
            ttl_sec=600,
        )
        await ws_hub.push(d.device_id, serialize_command(cmd))

    response.headers["ETag"] = f'"{new_ver}"'
    return {"policy_id": pol.policy_id, "version": new_ver, "epoch": pol.epoch}


@router.get("/agent/policy")
def agent_fetch_signed_policy(
    dev: Device = Depends(get_device_auth),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings_dep),
):
    if not dev.default_child_id:
        raise HTTPException(status_code=404, detail="Thiết bị chưa gắn với hồ sơ trẻ")
    pol = db.query(Policy).filter(Policy.child_id == dev.default_child_id).first()
    if not pol:
        raise HTTPException(status_code=404, detail="Chưa có chính sách")
    pv = (
        db.query(PolicyVersion)
        .filter(PolicyVersion.policy_id == pol.policy_id, PolicyVersion.version == pol.current_version)
        .first()
    )
    if not pv:
        raise HTTPException(status_code=404, detail="Không tìm thấy phiên bản chính sách")

    body_dict = json.loads(pv.body_json)
    exp = datetime.now(timezone.utc) + timedelta(days=int(body_dict.get("offline_grace_days", 7)))
    body_hash, sig_b64 = sign_policy(
        settings.ed25519_priv_b64, dev.device_id, pol.epoch, pol.current_version, exp, body_dict
    )
    return {
        "policy_id": pol.policy_id,
        "child_id": dev.default_child_id,
        "device_id": dev.device_id,
        "epoch": pol.epoch,
        "version": pol.current_version,
        "expires_at": exp.isoformat().replace("+00:00", "Z"),
        "body": body_dict,
        "body_sha256": body_hash,
        "signature": sig_b64,
    }


@router.post("/child-view/token")
def issue_child_view_token(
    child_id: str,
    ctx: AuthContext = Depends(require_parent),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings_dep),
):
    scoped_child(db, ctx, child_id)
    tok = create_access_jwt(
        f"child:{child_id}",
        "child-view",
        ctx.household_id,
        settings,
        ttl_minutes=60,
        extra={"child_id": child_id},
    )
    return {"token": tok, "child_id": child_id, "expires_in_sec": 3600}
