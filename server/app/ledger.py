"""Append-only Time Ledger & Atomic Daily Projection Engine (Section 2.4)."""

from __future__ import annotations

import uuid
from datetime import date, datetime, timedelta, timezone
from zoneinfo import ZoneInfo

from sqlalchemy import text
from sqlalchemy.orm import Session

from common.contracts.schemas import PolicyBody
from server.app.models import DailyUsage, Device, QuotaLease, TimeLedger


def household_local_date(tz_name: str, at_utc: datetime | None = None) -> date:
    dt = at_utc or datetime.now(timezone.utc)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    try:
        tz = ZoneInfo(tz_name)
    except Exception:
        tz = timezone.utc
    return dt.astimezone(tz).date()


def record_ledger_entry(
    db: Session,
    *,
    child_id: str,
    local_date: date,
    bucket: str,
    entry_type: str,
    delta_sec: int,
    source_type: str,
    source_id: str,
    idempotency_key: str,
    actor_type: str,
    actor_id: str,
    note: str = "",
    reverses_entry_id: int | None = None,
) -> bool:
    """Insert append-only ledger entry and atomically update daily_usage projection.

    Returns True if newly inserted, False if idempotent duplicate.
    """
    now_iso = datetime.now(timezone.utc).isoformat()
    res = db.execute(
        text(
            """
            INSERT INTO time_ledger(
                child_id, local_date, bucket, entry_type, delta_sec,
                source_type, source_id, idempotency_key, reverses_entry_id,
                actor_type, actor_id, note, created_at
            ) VALUES (
                :child_id, :local_date, :bucket, :entry_type, :delta_sec,
                :source_type, :source_id, :idempotency_key, :reverses_entry_id,
                :actor_type, :actor_id, :note, :created_at
            )
            ON CONFLICT(idempotency_key) DO NOTHING
            """
        ),
        {
            "child_id": child_id,
            "local_date": local_date.isoformat(),
            "bucket": bucket,
            "entry_type": entry_type,
            "delta_sec": delta_sec,
            "source_type": source_type,
            "source_id": source_id,
            "idempotency_key": idempotency_key,
            "reverses_entry_id": reverses_entry_id,
            "actor_type": actor_type,
            "actor_id": actor_id,
            "note": note,
            "created_at": now_iso,
        },
    )
    if res.rowcount != 1:
        return False

    entry_id = res.lastrowid
    granted_inc = delta_sec if entry_type in {"GRANT_DAILY", "GRANT_ADJUST"} else 0
    bonus_inc = delta_sec if entry_type == "BONUS_TASK" else 0
    override_inc = delta_sec if entry_type == "OVERRIDE" else 0
    used_inc = -delta_sec if entry_type == "USAGE" else 0
    if entry_type == "REVERSAL" and reverses_entry_id is not None:
        orig = db.query(TimeLedger).filter(TimeLedger.entry_id == reverses_entry_id).first()
        if orig:
            if orig.entry_type == "USAGE":
                used_inc = -delta_sec  # negative delta_sec was negative, reversal delta_sec is positive -> reduces used_sec
            elif orig.entry_type in {"GRANT_DAILY", "GRANT_ADJUST"}:
                granted_inc = delta_sec
            elif orig.entry_type == "BONUS_TASK":
                bonus_inc = delta_sec
            elif orig.entry_type == "OVERRIDE":
                override_inc = delta_sec

    db.execute(
        text(
            """
            INSERT INTO daily_usage(
                child_id, local_date, bucket, granted_sec, bonus_sec,
                override_sec, used_sec, balance_sec, last_entry_id, updated_at
            ) VALUES (
                :child_id, :local_date, :bucket, :granted_inc, :bonus_inc,
                :override_inc, :used_inc, :delta_sec, :entry_id, :updated_at
            )
            ON CONFLICT(child_id, local_date, bucket) DO UPDATE SET
                granted_sec = daily_usage.granted_sec + :granted_inc,
                bonus_sec = daily_usage.bonus_sec + :bonus_inc,
                override_sec = daily_usage.override_sec + :override_inc,
                used_sec = daily_usage.used_sec + :used_inc,
                balance_sec = daily_usage.balance_sec + :delta_sec,
                last_entry_id = :entry_id,
                updated_at = :updated_at
            """
        ),
        {
            "child_id": child_id,
            "local_date": local_date.isoformat(),
            "bucket": bucket,
            "granted_inc": granted_inc,
            "bonus_inc": bonus_inc,
            "override_inc": override_inc,
            "used_inc": used_inc,
            "delta_sec": delta_sec,
            "entry_id": entry_id,
            "updated_at": now_iso,
        },
    )
    return True


def ensure_daily_grant(
    db: Session,
    child_id: str,
    local_date: date,
    body: PolicyBody,
    policy_version_id: str,
) -> None:
    """Idempotently grant daily TOTAL + budgeted category quotas for local_date."""
    is_weekend = local_date.weekday() >= 5
    total_sec = (body.weekend_quota_min if is_weekend else body.weekday_quota_min) * 60
    record_ledger_entry(
        db,
        child_id=child_id,
        local_date=local_date,
        bucket="TOTAL",
        entry_type="GRANT_DAILY",
        delta_sec=total_sec,
        source_type="policy_version",
        source_id=policy_version_id,
        idempotency_key=f"grant:{child_id}:{local_date.isoformat()}:TOTAL",
        actor_type="system",
        actor_id="scheduler",
        note="Cấp hạn mức ngày mặc định",
    )
    for cat, mins in (body.category_budgets_min or {}).items():
        bucket = cat.upper()
        record_ledger_entry(
            db,
            child_id=child_id,
            local_date=local_date,
            bucket=bucket,
            entry_type="GRANT_DAILY",
            delta_sec=mins * 60,
            source_type="policy_version",
            source_id=policy_version_id,
            idempotency_key=f"grant:{child_id}:{local_date.isoformat()}:{bucket}",
            actor_type="system",
            actor_id="scheduler",
            note=f"Ngân sách nhóm {cat}",
        )


def reconcile_ledger(db: Session) -> list[dict]:
    """Verify daily_usage.balance_sec == SUM(time_ledger.delta_sec) for every row."""
    rows = db.execute(
        text(
            """
            SELECT u.child_id, u.local_date, u.bucket, u.balance_sec, SUM(l.delta_sec) AS ledger_balance
            FROM daily_usage u
            JOIN time_ledger l
              ON u.child_id = l.child_id AND u.local_date = l.local_date AND u.bucket = l.bucket
            GROUP BY u.child_id, u.local_date, u.bucket
            HAVING u.balance_sec <> SUM(l.delta_sec)
            """
        )
    ).mappings().all()
    return [dict(r) for r in rows]


def issue_quota_lease(
    db: Session,
    child_id: str,
    device_id: str,
    local_date: date,
    bucket: str = "TOTAL",
    max_lease_sec: int = 900,
) -> int:
    """Issue a bounded quota lease for offline/multi-device protection (Section 2.4e)."""
    usage = (
        db.query(DailyUsage)
        .filter(
            DailyUsage.child_id == child_id,
            DailyUsage.local_date == local_date,
            DailyUsage.bucket == bucket,
        )
        .first()
    )
    balance = max(0, usage.balance_sec) if usage else 0
    active_devices = (
        db.query(Device)
        .filter(
            Device.default_child_id == child_id,
            Device.status == "ACTIVE",
        )
        .count()
    )
    divisor = max(1, active_devices)
    share = min(balance // divisor if balance >= divisor else balance, max_lease_sec)
    # Close old active leases for this device
    db.query(QuotaLease).filter(
        QuotaLease.device_id == device_id,
        QuotaLease.local_date == local_date,
        QuotaLease.bucket == bucket,
        QuotaLease.status == "ACTIVE",
    ).update({"status": "CLOSED"})

    now = datetime.now(timezone.utc)
    lease = QuotaLease(
        lease_id=str(uuid.uuid4()),
        child_id=child_id,
        device_id=device_id,
        local_date=local_date,
        bucket=bucket,
        leased_sec=share,
        consumed_sec=0,
        issued_at=now,
        expires_at=now + timedelta(minutes=30),
        status="ACTIVE",
    )
    db.add(lease)
    db.flush()
    return share
