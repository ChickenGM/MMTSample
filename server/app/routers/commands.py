"""Urgent commands (WS + durable fallback), child requests, and reward tasks."""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from server.app.audit import write_audit
from server.app.config import Settings
from server.app.ledger import household_local_date, record_ledger_entry
from server.app.models import ChildRequest, Device, Household, RewardTask
from server.app.security import (
    AuthContext,
    client_ip_from_request,
    dec_col,
    enc_col,
    get_db,
    get_device_auth,
    get_settings_dep,
    rate_limiter,
    require_parent,
    require_parent_or_child,
    scoped_child,
    scoped_device,
)
from server.app.ws_hub import create_command, serialize_command, ws_hub

router = APIRouter(prefix="/api/v1", tags=["commands_requests"])


class CommandCreateIn(BaseModel):
    type: Literal["LOCK", "UNLOCK", "ADD_TIME", "PAUSE", "DELETE_DATA"]
    minutes: int = Field(default=15, ge=1, le=240)
    reason: str = Field(default="Phụ huynh gửi lệnh từ xa", max_length=200)


class AgentRequestCreateIn(BaseModel):
    kind: Literal["MORE_TIME", "WRONG_BLOCK"]
    subject: str | None = Field(default=None, max_length=255)
    message: str = Field(default="", max_length=300)


class RequestDecideIn(BaseModel):
    approve: bool
    granted_minutes: int = Field(default=15, ge=0, le=120)
    response: str = Field(default="", max_length=255)


class RewardTaskIn(BaseModel):
    child_id: str
    title: str = Field(min_length=2, max_length=200)
    reward_minutes: int = Field(default=15, ge=1, le=180)


@router.post("/devices/{device_id}/commands", status_code=status.HTTP_201_CREATED)
async def send_urgent_command(
    device_id: str,
    payload: CommandCreateIn,
    request: Request,
    ctx: AuthContext = Depends(require_parent),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings_dep),
):
    dev = scoped_device(db, ctx, device_id)
    cmd_payload = {"reason": payload.reason}
    if payload.type == "ADD_TIME":
        cmd_payload["minutes"] = payload.minutes
    elif payload.type == "PAUSE":
        cmd_payload["minutes"] = 120

    cmd = create_command(db, dev.device_id, payload.type, cmd_payload, ctx.actor_id, ttl_sec=900)

    if payload.type == "ADD_TIME" and dev.default_child_id:
        hh = db.query(Household).filter(Household.household_id == ctx.household_id).first()
        ldate = household_local_date(hh.timezone if hh else "Asia/Ho_Chi_Minh")
        record_ledger_entry(
            db,
            child_id=dev.default_child_id,
            local_date=ldate,
            bucket="TOTAL",
            entry_type="OVERRIDE",
            delta_sec=payload.minutes * 60,
            source_type="command",
            source_id=cmd.command_id,
            idempotency_key=f"ovr:{cmd.command_id}",
            actor_type="parent",
            actor_id=ctx.actor_id,
            note=f"Cộng thêm {payload.minutes} phút ({payload.reason})",
        )
        db.commit()

    write_audit(
        db,
        ctx.role,
        ctx.actor_id,
        f"CMD_{payload.type}",
        "command",
        cmd.command_id,
        settings,
        child_id=dev.default_child_id,
        new_val=cmd_payload,
        ip=client_ip_from_request(request),
    )
    db.commit()
    pushed = await ws_hub.push(dev.device_id, serialize_command(cmd))
    return {"command_id": cmd.command_id, "type": cmd.type, "pushed_ws": pushed}


@router.post("/agent/requests", status_code=status.HTTP_201_CREATED)
def agent_create_request(
    payload: AgentRequestCreateIn,
    dev: Device = Depends(get_device_auth),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings_dep),
):
    if not dev.default_child_id:
        raise HTTPException(status_code=400, detail="Thiết bị chưa gắn hồ sơ trẻ")
    if not rate_limiter.check(f"req:{dev.default_child_id}", limit=3, window_sec=900):
        raise HTTPException(
            status_code=429,
            detail="Em đã gửi 3 yêu cầu trong 15 phút vừa qua. Chờ một chút rồi gửi lại nhé!",
        )

    req_id = str(uuid.uuid4())
    row = ChildRequest(
        request_id=req_id,
        child_id=dev.default_child_id,
        device_id=dev.device_id,
        kind=payload.kind,
        subject=payload.subject,
        message_enc=enc_col(payload.message, settings),
        status="PENDING",
    )
    db.add(row)
    db.commit()
    return {"request_id": req_id, "status": "PENDING"}


@router.get("/requests")
def list_requests(
    child_id: str | None = None,
    ctx: AuthContext = Depends(require_parent_or_child),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings_dep),
):
    if ctx.role == "child-view":
        target_child = ctx.child_id
    else:
        target_child = child_id
    q = db.query(ChildRequest)
    if target_child:
        scoped_child(db, ctx, target_child)
        q = q.filter(ChildRequest.child_id == target_child)
    else:
        # Restrict to children of this household
        from server.app.models import Child

        cids = [
            c.child_id
            for c in db.query(Child).filter(Child.household_id == ctx.household_id).all()
        ]
        q = q.filter(ChildRequest.child_id.in_(cids))

    rows = q.order_by(ChildRequest.created_at.desc()).limit(50).all()
    return {
        "items": [
            {
                "request_id": r.request_id,
                "child_id": r.child_id,
                "device_id": r.device_id,
                "kind": r.kind,
                "subject": r.subject,
                "message": dec_col(r.message_enc, settings) if r.message_enc else "",
                "status": r.status,
                "response": r.response,
                "granted_sec": r.granted_sec,
                "created_at": r.created_at.isoformat() if r.created_at else None,
            }
            for r in rows
        ]
    }


@router.post("/requests/{request_id}/decide")
async def decide_request(
    request_id: str,
    payload: RequestDecideIn,
    request: Request,
    ctx: AuthContext = Depends(require_parent),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings_dep),
):
    row = db.query(ChildRequest).filter(ChildRequest.request_id == request_id).first()
    if not row:
        raise HTTPException(status_code=404, detail="Không tìm thấy yêu cầu")
    scoped_child(db, ctx, row.child_id)

    if row.status != "PENDING":
        return {"request_id": row.request_id, "status": row.status, "idempotent": True}

    now = datetime.now(timezone.utc)
    row.decided_by = ctx.actor_id
    row.decided_at = now
    row.status = "APPROVED" if payload.approve else "DENIED"
    row.response = payload.response or ("Ba mẹ đã đồng ý" if payload.approve else "Chưa thể đồng ý lúc này")

    if payload.approve and row.kind == "MORE_TIME" and payload.granted_minutes > 0:
        row.granted_sec = payload.granted_minutes * 60
        cmd = create_command(
            db,
            row.device_id,
            "ADD_TIME",
            {"minutes": payload.granted_minutes, "reason": row.response},
            ctx.actor_id,
            ttl_sec=900,
        )
        row.command_id = cmd.command_id
        hh = db.query(Household).filter(Household.household_id == ctx.household_id).first()
        ldate = household_local_date(hh.timezone if hh else "Asia/Ho_Chi_Minh")
        record_ledger_entry(
            db,
            child_id=row.child_id,
            local_date=ldate,
            bucket="TOTAL",
            entry_type="OVERRIDE",
            delta_sec=row.granted_sec,
            source_type="child_request",
            source_id=row.request_id,
            idempotency_key=f"ovr:{cmd.command_id}",
            actor_type="parent",
            actor_id=ctx.actor_id,
            note=f"Duyệt yêu cầu xin thêm {payload.granted_minutes} phút",
        )
        db.commit()
        await ws_hub.push(row.device_id, serialize_command(cmd))
    else:
        db.commit()

    write_audit(
        db,
        ctx.role,
        ctx.actor_id,
        "DECIDE_REQUEST",
        "child_request",
        row.request_id,
        settings,
        child_id=row.child_id,
        new_val={"status": row.status, "granted_sec": row.granted_sec},
        ip=client_ip_from_request(request),
    )
    db.commit()
    return {"request_id": row.request_id, "status": row.status, "granted_sec": row.granted_sec}


@router.get("/tasks")
def list_tasks(
    child_id: str,
    ctx: AuthContext = Depends(require_parent_or_child),
    db: Session = Depends(get_db),
):
    scoped_child(db, ctx, child_id)
    rows = (
        db.query(RewardTask)
        .filter(RewardTask.child_id == child_id)
        .order_by(RewardTask.created_at.desc())
        .all()
    )
    return {
        "items": [
            {
                "task_id": t.task_id,
                "title": t.title,
                "reward_minutes": t.reward_sec // 60,
                "status": t.status,
            }
            for t in rows
        ]
    }


@router.post("/tasks", status_code=status.HTTP_201_CREATED)
def create_task(
    payload: RewardTaskIn,
    ctx: AuthContext = Depends(require_parent),
    db: Session = Depends(get_db),
):
    scoped_child(db, ctx, payload.child_id)
    t = RewardTask(
        task_id=str(uuid.uuid4()),
        child_id=payload.child_id,
        title=payload.title.strip(),
        reward_sec=payload.reward_minutes * 60,
        status="OPEN",
    )
    db.add(t)
    db.commit()
    return {"task_id": t.task_id, "title": t.title, "reward_minutes": payload.reward_minutes}


@router.post("/tasks/{task_id}/approve")
async def approve_task(
    task_id: str,
    ctx: AuthContext = Depends(require_parent),
    db: Session = Depends(get_db),
):
    t = db.query(RewardTask).filter(RewardTask.task_id == task_id).first()
    if not t:
        raise HTTPException(status_code=404, detail="Không tìm thấy nhiệm vụ")
    scoped_child(db, ctx, t.child_id)
    if t.status == "APPROVED":
        return {"task_id": t.task_id, "status": "APPROVED"}
    t.status = "APPROVED"
    t.approved_by = ctx.actor_id
    t.approved_at = datetime.now(timezone.utc)
    hh = db.query(Household).filter(Household.household_id == ctx.household_id).first()
    ldate = household_local_date(hh.timezone if hh else "Asia/Ho_Chi_Minh")
    record_ledger_entry(
        db,
        child_id=t.child_id,
        local_date=ldate,
        bucket="TOTAL",
        entry_type="BONUS_TASK",
        delta_sec=t.reward_sec,
        source_type="reward_task",
        source_id=t.task_id,
        idempotency_key=f"task:{t.task_id}",
        actor_type="parent",
        actor_id=ctx.actor_id,
        note=f"Thưởng hoàn thành: {t.title}",
    )
    db.commit()
    devs = db.query(Device).filter(Device.default_child_id == t.child_id, Device.status == "ACTIVE").all()
    for d in devs:
        cmd = create_command(
            db, d.device_id, "ADD_TIME",
            {"minutes": t.reward_sec // 60, "reason": f"Thưởng nhiệm vụ: {t.title}"}, ctx.actor_id,
        )
        await ws_hub.push(d.device_id, serialize_command(cmd))
    return {"task_id": t.task_id, "status": "APPROVED", "reward_sec": t.reward_sec}
