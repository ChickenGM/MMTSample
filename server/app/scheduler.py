"""Background maintenance jobs: daily grants, 90-day retention, request expiry, audit verify."""

from __future__ import annotations

import asyncio
import json
from datetime import datetime, timedelta, timezone

from sqlalchemy.orm import Session

from common.contracts.schemas import PolicyBody
from server.app.audit import verify_audit_chain
from server.app.config import Settings
from server.app.ledger import ensure_daily_grant, household_local_date, reconcile_ledger
from server.app.models import (
    AuditLog,
    Child,
    ChildRequest,
    Command,
    DailySubjectStat,
    DailyUsage,
    EnrollmentCode,
    Household,
    Policy,
    PolicyVersion,
    QuotaLease,
    RewardTask,
    SessionModel,
    SystemEvent,
    TimeLedger,
    UsageEvent,
)


def run_retention_cleanup(db: Session, settings: Settings, now: datetime | None = None) -> dict[str, int]:
    """Delete usage/ledger/request rows older than 90 days; clean expired sessions/codes."""
    ref_now = now or datetime.now(timezone.utc)
    cutoff_90 = ref_now - timedelta(days=settings.retention_days)
    cutoff_30 = ref_now - timedelta(days=30)
    cutoff_audit = ref_now - timedelta(days=settings.audit_retention_days)
    cutoff_date = cutoff_90.date()

    counts = {
        "usage_event": db.query(UsageEvent).filter(UsageEvent.ts < cutoff_90).delete(synchronize_session=False),
        "system_event": db.query(SystemEvent).filter(SystemEvent.ts < cutoff_90).delete(synchronize_session=False),
        "time_ledger": db.query(TimeLedger).filter(TimeLedger.local_date < cutoff_date).delete(synchronize_session=False),
        "daily_usage": db.query(DailyUsage).filter(DailyUsage.local_date < cutoff_date).delete(synchronize_session=False),
        "daily_subject_stat": db.query(DailySubjectStat).filter(DailySubjectStat.local_date < cutoff_date).delete(synchronize_session=False),
        "child_request": db.query(ChildRequest).filter(ChildRequest.created_at < cutoff_90).delete(synchronize_session=False),
        "reward_task": db.query(RewardTask).filter(RewardTask.created_at < cutoff_90).delete(synchronize_session=False),
        "command": db.query(Command).filter(Command.created_at < cutoff_30).delete(synchronize_session=False),
        "quota_lease": db.query(QuotaLease).filter(QuotaLease.issued_at < ref_now - timedelta(days=7)).delete(synchronize_session=False),
        "session": db.query(SessionModel).filter(SessionModel.expires_at < ref_now - timedelta(days=1)).delete(synchronize_session=False),
        "enrollment_code": db.query(EnrollmentCode).filter(EnrollmentCode.expires_at < ref_now - timedelta(days=1)).delete(synchronize_session=False),
        "audit_log": db.query(AuditLog).filter(AuditLog.ts < cutoff_audit).delete(synchronize_session=False),
    }

    # Expire stale pending child requests (> 30 min)
    exp_cutoff = ref_now - timedelta(minutes=30)
    db.query(ChildRequest).filter(
        ChildRequest.status == "PENDING", ChildRequest.created_at < exp_cutoff
    ).update({"status": "EXPIRED", "response": "Hết thời gian chờ phản hồi tự động"})

    db.commit()
    return counts


def run_daily_grants_for_all_children(db: Session) -> int:
    """Ensure every active child has GRANT_DAILY for today in their household timezone."""
    children = db.query(Child).filter(Child.deleted_at.is_(None)).all()
    count = 0
    for child in children:
        hh = db.query(Household).filter(Household.household_id == child.household_id).first()
        tz_name = hh.timezone if hh else "Asia/Ho_Chi_Minh"
        ldate = household_local_date(tz_name)
        pol = db.query(Policy).filter(Policy.child_id == child.child_id).first()
        if not pol:
            continue
        pv = (
            db.query(PolicyVersion)
            .filter(PolicyVersion.policy_id == pol.policy_id, PolicyVersion.version == pol.current_version)
            .first()
        )
        if not pv:
            continue
        body = PolicyBody.model_validate(json.loads(pv.body_json))
        ensure_daily_grant(db, child.child_id, ldate, body, pv.policy_version_id)
        count += 1
    db.commit()
    return count


async def scheduler_loop(session_factory, settings: Settings, stop_event: asyncio.Event) -> None:
    """Periodic background maintenance loop."""
    while not stop_event.is_set():
        try:
            db = session_factory()
            try:
                run_daily_grants_for_all_children(db)
                run_retention_cleanup(db, settings)
                reconcile_ledger(db)
                verify_audit_chain(db)
            finally:
                db.close()
        except Exception:
            pass
        try:
            await asyncio.wait_for(stop_event.wait(), timeout=60.0)
        except asyncio.TimeoutError:
            continue
