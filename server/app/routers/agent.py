"""Agent heartbeat, idempotent batch events, token rotation, child consent, and command ACK."""

from __future__ import annotations

import json
import secrets
import uuid
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field
from sqlalchemy import text
from sqlalchemy.orm import Session

from common.contracts.schemas import CommandAck, SystemEventIn, UsageEventIn
from server.app.audit import write_audit
from server.app.config import Settings
from server.app.ledger import (
    household_local_date,
    issue_quota_lease,
    record_ledger_entry,
)
from server.app.models import (
    Child,
    Consent,
    DailyUsage,
    DeletionTombstone,
    Device,
    DeviceToken,
    Household,
    Policy,
)
from server.app.security import (
    client_ip_from_request,
    create_access_jwt,
    enc_col,
    get_db,
    get_device_auth,
    get_settings_dep,
    hash_token,
    rate_limiter,
)
from server.app.ws_hub import mark_command_acked, pending_commands_for_device

router = APIRouter(prefix="/api/v1/agent", tags=["agent"])

INFRA_DOMAINS = {
    "googleapis.com",
    "gstatic.com",
    "akamai.com",
    "akamaiedge.net",
    "cloudfront.net",
    "fastly.net",
    "msftconnecttest.com",
    "msftncsi.com",
    "windowsupdate.com",
    "digicert.com",
    "letsencrypt.org",
}


class HeartbeatIn(BaseModel):
    policy_version: int = 0
    used_today_sec: int = 0
    mode: str = "ACTIVE"
    device_utc: datetime | None = None


class EventBatchIn(BaseModel):
    usage_events: list[UsageEventIn] = Field(default_factory=list, max_length=200)
    system_events: list[SystemEventIn] = Field(default_factory=list, max_length=200)


class RefreshIn(BaseModel):
    refresh_token: str


class ChildConsentIn(BaseModel):
    accepted: bool
    text_version: str = "1.0.0"


@router.post("/heartbeat")
def agent_heartbeat(
    payload: HeartbeatIn,
    dev: Device = Depends(get_device_auth),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings_dep),
):
    now = datetime.now(timezone.utc)
    dev.last_seen_at = now

    pol = None
    balance_sec = 0
    lease_sec = 0
    if dev.default_child_id:
        pol = db.query(Policy).filter(Policy.child_id == dev.default_child_id).first()
        hh = db.query(Household).filter(Household.household_id == dev.household_id).first()
        ldate = household_local_date(hh.timezone if hh else "Asia/Ho_Chi_Minh")
        usage = (
            db.query(DailyUsage)
            .filter(
                DailyUsage.child_id == dev.default_child_id,
                DailyUsage.local_date == ldate,
                DailyUsage.bucket == "TOTAL",
            )
            .first()
        )
        balance_sec = max(0, usage.balance_sec) if usage else 0
        lease_sec = issue_quota_lease(db, dev.default_child_id, dev.device_id, ldate)

    skew_sec = 0
    if payload.device_utc:
        dev_utc = (
            payload.device_utc.replace(tzinfo=timezone.utc)
            if payload.device_utc.tzinfo is None
            else payload.device_utc.astimezone(timezone.utc)
        )
        skew_sec = int((dev_utc - now).total_seconds())

    db.commit()
    child_view_tok = (
        create_access_jwt(
            f"child:{dev.default_child_id}",
            "child-view",
            dev.household_id,
            settings,
            ttl_minutes=60,
            extra={"child_id": dev.default_child_id},
        )
        if dev.default_child_id
        else None
    )
    return {
        "server_utc": now.isoformat().replace("+00:00", "Z"),
        "skew_sec": skew_sec,
        "latest_policy_version": pol.current_version if pol else 0,
        "policy_outdated": bool(pol and pol.current_version != payload.policy_version),
        "pending_commands": pending_commands_for_device(db, dev.device_id),
        "balance_sec": balance_sec,
        "quota_lease_sec": lease_sec,
        "child_view_token": child_view_tok,
    }


@router.post("/events:batch")
def upload_events_batch(
    payload: EventBatchIn,
    dev: Device = Depends(get_device_auth),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings_dep),
):
    if not rate_limiter.check(f"events:{dev.device_id}", limit=120, window_sec=60):
        raise HTTPException(status_code=429, detail="Vượt quá tần suất gửi sự kiện")

    hh = db.query(Household).filter(Household.household_id == dev.household_id).first()
    tz_name = hh.timezone if hh else "Asia/Ho_Chi_Minh"

    tombstone = (
        db.query(DeletionTombstone)
        .filter(DeletionTombstone.child_id == dev.default_child_id)
        .order_by(DeletionTombstone.deleted_before.desc())
        .first()
        if dev.default_child_id
        else None
    )
    tomb_cutoff = None
    if tombstone:
        tomb_cutoff = (
            tombstone.deleted_before.replace(tzinfo=timezone.utc)
            if tombstone.deleted_before.tzinfo is None
            else tombstone.deleted_before.astimezone(timezone.utc)
        )

    accepted_usage = 0
    ignored_tombstone = 0
    duplicate_usage = 0

    for ev in payload.usage_events:
        ev_ts = ev.ts.replace(tzinfo=timezone.utc) if ev.ts.tzinfo is None else ev.ts.astimezone(timezone.utc)
        if tomb_cutoff and ev_ts <= tomb_cutoff:
            ignored_tombstone += 1
            continue
        child_id = dev.default_child_id or ev.child_id
        # Verify child belongs to device household
        child = (
            db.query(Child)
            .filter(Child.child_id == child_id, Child.household_id == dev.household_id)
            .first()
        )
        if not child:
            continue

        res = db.execute(
            text(
                """
                INSERT INTO usage_event(
                    event_id, device_id, child_id, ts, type, subject_enc, duration_sec, policy_id, received_at
                ) VALUES (
                    :event_id, :device_id, :child_id, :ts, :type, :subject_enc, :duration_sec, :policy_id, :received_at
                )
                ON CONFLICT(event_id) DO NOTHING
                """
            ),
            {
                "event_id": ev.event_id,
                "device_id": dev.device_id,
                "child_id": child_id,
                "ts": ev_ts.isoformat(),
                "type": ev.type,
                "subject_enc": enc_col(ev.subject, settings) or "",
                "duration_sec": ev.duration_sec,
                "policy_id": ev.policy_id,
                "received_at": datetime.now(timezone.utc).isoformat(),
            },
        )
        if res.rowcount != 1:
            duplicate_usage += 1
            continue
        accepted_usage += 1

        ldate = household_local_date(tz_name, ev_ts)
        subj_low = ev.subject.strip().lower()
        subj_type = "DOMAIN" if ev.type in {"domain_query", "blocked_domain"} else "APP"
        if not (subj_type == "DOMAIN" and subj_low in INFRA_DOMAINS):
            q_inc = 1 if ev.type == "domain_query" else 0
            b_inc = 1 if ev.type in {"blocked_app", "blocked_domain"} else 0
            db.execute(
                text(
                    """
                    INSERT INTO daily_subject_stat(child_id, local_date, subject_type, subject, duration_sec, query_count, blocked_count)
                    VALUES (:c, :d, :st, :s, :dur, :q, :b)
                    ON CONFLICT(child_id, local_date, subject_type, subject) DO UPDATE SET
                        duration_sec = daily_subject_stat.duration_sec + :dur,
                        query_count = daily_subject_stat.query_count + :q,
                        blocked_count = daily_subject_stat.blocked_count + :b
                    """
                ),
                {
                    "c": child_id,
                    "d": ldate.isoformat(),
                    "st": subj_type,
                    "s": subj_low,
                    "dur": ev.duration_sec,
                    "q": q_inc,
                    "b": b_inc,
                },
            )

        if ev.duration_sec > 0 and ev.type in {"app_stop", "app_start"}:
            record_ledger_entry(
                db,
                child_id=child_id,
                local_date=ldate,
                bucket="TOTAL",
                entry_type="USAGE",
                delta_sec=-ev.duration_sec,
                source_type="usage_event",
                source_id=ev.event_id,
                idempotency_key=f"use:{ev.event_id}:TOTAL",
                actor_type="device",
                actor_id=dev.device_id,
                note=f"Sử dụng {subj_low}",
            )

    accepted_sys = 0
    for sev in payload.system_events:
        sev_ts = sev.ts.replace(tzinfo=timezone.utc) if sev.ts.tzinfo is None else sev.ts.astimezone(timezone.utc)
        res = db.execute(
            text(
                """
                INSERT INTO system_event(sys_event_id, device_id, type, detail_json, ts, received_at)
                VALUES (:id, :dev, :type, :detail, :ts, :recv)
                ON CONFLICT(sys_event_id) DO NOTHING
                """
            ),
            {
                "id": sev.sys_event_id,
                "dev": dev.device_id,
                "type": sev.type,
                "detail": json.dumps(sev.detail, ensure_ascii=False),
                "ts": sev_ts.isoformat(),
                "recv": datetime.now(timezone.utc).isoformat(),
            },
        )
        if res.rowcount == 1:
            accepted_sys += 1

    db.commit()
    return {
        "accepted_usage": accepted_usage,
        "duplicate_usage": duplicate_usage,
        "ignored_tombstone": ignored_tombstone,
        "accepted_system": accepted_sys,
    }


@router.post("/commands/{command_id}/ack")
def ack_command(
    command_id: str,
    payload: CommandAck,
    dev: Device = Depends(get_device_auth),
    db: Session = Depends(get_db),
):
    ok = mark_command_acked(db, dev.device_id, command_id, payload.status)
    if not ok:
        raise HTTPException(status_code=404, detail="Không tìm thấy lệnh")
    return {"command_id": command_id, "status": payload.status}


@router.post("/token/refresh")
def refresh_device_token(
    payload: RefreshIn,
    request: Request,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings_dep),
):
    tok_h = hash_token(payload.refresh_token)
    row = db.query(DeviceToken).filter(DeviceToken.refresh_hash == tok_h).first()
    if not row:
        raise HTTPException(status_code=401, detail="Refresh token không hợp lệ")

    now = datetime.now(timezone.utc)
    if row.revoked_at is not None:
        # Refresh token reuse detected -> revoke entire token family!
        db.query(DeviceToken).filter(DeviceToken.family_id == row.family_id).update({"revoked_at": now})
        write_audit(
            db, "system", row.device_id, "TOKEN_REUSE_DETECTED", "device_token",
            row.family_id, settings, ip=client_ip_from_request(request),
        )
        db.commit()
        raise HTTPException(status_code=401, detail="Phát hiện dùng lại refresh token, đã thu hồi phiên thiết bị")

    exp = row.expires_at if row.expires_at.tzinfo else row.expires_at.replace(tzinfo=timezone.utc)
    if exp <= now:
        raise HTTPException(status_code=401, detail="Refresh token đã hết hạn")

    dev = db.query(Device).filter(Device.device_id == row.device_id).first()
    if not dev or dev.status != "ACTIVE":
        raise HTTPException(status_code=401, detail="Thiết bị đã bị thu hồi")

    row.revoked_at = now
    new_refresh = secrets.token_urlsafe(40)
    new_row = DeviceToken(
        token_id=str(uuid.uuid4()),
        device_id=dev.device_id,
        family_id=row.family_id,
        refresh_hash=hash_token(new_refresh),
        expires_at=now + timedelta(days=settings.refresh_token_ttl_days),
        rotated_from=row.token_id,
    )
    db.add(new_row)
    access_tok = create_access_jwt(
        dev.device_id, "device", dev.household_id, settings, ttl_minutes=settings.access_token_ttl_min
    )
    db.commit()
    return {
        "access_token": access_tok,
        "refresh_token": new_refresh,
        "expires_in_sec": settings.access_token_ttl_min * 60,
    }


@router.post("/consent")
def record_child_consent(
    payload: ChildConsentIn,
    request: Request,
    dev: Device = Depends(get_device_auth),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings_dep),
):
    if not dev.default_child_id:
        raise HTTPException(status_code=400, detail="Thiết bị chưa gắn hồ sơ trẻ")
    c = Consent(
        consent_id=str(uuid.uuid4()),
        child_id=dev.default_child_id,
        kind="CHILD",
        text_version=payload.text_version,
        device_id=dev.device_id,
        granted_at=datetime.now(timezone.utc),
        revoked_at=None if payload.accepted else datetime.now(timezone.utc),
    )
    db.add(c)
    write_audit(
        db, "child", dev.default_child_id, "CHILD_CONSENT", "consent", c.consent_id,
        settings, child_id=dev.default_child_id,
        new_val={"accepted": payload.accepted, "text_version": payload.text_version},
        ip=client_ip_from_request(request),
    )
    db.commit()
    return {"consent_id": c.consent_id, "accepted": payload.accepted}
