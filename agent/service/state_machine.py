"""Enforcement State Machine (ACTIVE, WARN_10/5/1, GRACE, LOCKED, PAUSED, EXPIRED)."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any

from agent.service.local_db import AgentLocalDB
from agent.service.time_engine import TimeEngine
from common.contracts.schemas import PolicyBody
from common.crypto.ed25519 import verify_policy_signature

EXPIRED_DEFAULT_WEEKDAY_MIN = 90


@dataclass
class EnforcementState:
    mode: str = "ACTIVE"  # ACTIVE | WARN_10 | WARN_5 | WARN_1 | GRACE | LOCKED | PAUSED | EXPIRED
    remaining_sec: int = 5400
    bucket_remaining: dict[str, int] = field(default_factory=dict)
    reason: str = ""
    actor: str = "Hệ thống"
    warning_level: int | None = None
    grace_seconds_left: int = 0
    offline_expired: bool = False


class PolicyEnforcer:
    """Evaluates policy, schedule 7x48, daily quota, category budgets, grace period, and offline expiry."""

    def __init__(self, local_db: AgentLocalDB, time_engine: TimeEngine, server_pub_b64: str = "") -> None:
        self.db = local_db
        self.time_engine = time_engine
        self.server_pub_b64 = server_pub_b64
        self.policy_id: str = "default"
        self.epoch: int = 1
        self.version: int = 0
        self.policy = PolicyBody()
        self.received_trusted_ts: datetime | None = None

        self._manual_locked: bool = False
        self._manual_lock_reason: str = ""
        self._manual_override_sec: int = 0
        self._pause_until: datetime | None = None
        self._grace_started_at: datetime | None = None
        self._last_warn_sent: set[tuple[str, int]] = set()
        self._tray_kill_locked: bool = False

        cached = self.db.load_policy()
        if cached:
            self.policy_id = cached["policy_id"]
            self.epoch = int(cached["epoch"])
            self.version = int(cached["version"])
            self.policy = PolicyBody.model_validate(cached["body"])
            self.received_trusted_ts = datetime.fromisoformat(cached["received_trusted_ts"])
            self.time_engine.tz_name = self.policy.timezone

    def apply_signed_policy(self, env: dict[str, Any]) -> tuple[bool, str]:
        """Verify Ed25519 signature, anti-rollback epoch/version, and cache policy."""
        if self.server_pub_b64:
            ok = verify_policy_signature(
                self.server_pub_b64,
                env["device_id"],
                int(env["epoch"]),
                int(env["version"]),
                env["expires_at"],
                env["body"],
                env["body_sha256"],
                env["signature"],
            )
            if not ok:
                return False, "invalid_signature"

        exp_dt = datetime.fromisoformat(str(env["expires_at"]).replace("Z", "+00:00"))
        if exp_dt <= self.time_engine.trusted_utc():
            return False, "policy_expired"

        new_epoch = int(env["epoch"])
        new_ver = int(env["version"])
        if new_epoch < self.epoch or (new_epoch == self.epoch and new_ver < self.version):
            return False, "rollback_rejected"

        now_iso = self.time_engine.trusted_utc().isoformat()
        self.db.save_policy(env, now_iso)
        self.policy_id = env["policy_id"]
        self.epoch = new_epoch
        self.version = new_ver
        self.policy = PolicyBody.model_validate(env["body"])
        self.received_trusted_ts = self.time_engine.trusted_utc()
        self.time_engine.tz_name = self.policy.timezone
        return True, "applied"

    def set_manual_lock(self, locked: bool, reason: str = "Phụ huynh khóa từ xa") -> None:
        self._manual_locked = locked
        self._manual_lock_reason = reason
        if not locked:
            self._grace_started_at = None
            self._tray_kill_locked = False

    def set_tray_kill_lock(self) -> None:
        self._tray_kill_locked = True
        self._manual_locked = True
        self._manual_lock_reason = "Biểu tượng hỗ trợ bị tắt nhiều lần (ADR-03)"

    def add_time_override(self, minutes: int) -> None:
        self._manual_override_sec += max(0, minutes) * 60
        self._manual_locked = False
        self._grace_started_at = None

    def set_pause(self, minutes: int = 120) -> None:
        self._pause_until = self.time_engine.trusted_utc() + timedelta(minutes=minutes)
        self._manual_locked = False
        self._grace_started_at = None

    def _schedule_slot_index(self, local_dt: datetime) -> int:
        # Monday = 0 .. Sunday = 6; 48 slots per day (30 min each)
        return local_dt.weekday() * 48 + local_dt.hour * 2 + (1 if local_dt.minute >= 30 else 0)

    def _seconds_until_blocked_slot(self, local_dt: datetime, sched: str) -> int | None:
        idx = self._schedule_slot_index(local_dt)
        if sched[idx] == "0":
            return 0
        # Look ahead up to 15 minutes for upcoming slot change
        sec_into_slot = (local_dt.minute % 30) * 60 + local_dt.second
        sec_to_next_slot = 1800 - sec_into_slot
        next_idx = (idx + 1) % 336
        if sched[next_idx] == "0":
            return sec_to_next_slot
        return None

    def _is_offline_expired(self) -> bool:
        if not self.received_trusted_ts:
            return False
        age = self.time_engine.trusted_utc() - self.received_trusted_ts
        return age > timedelta(days=self.policy.offline_grace_days)

    def evaluate(self, current_app_category: str = "unclassified") -> EnforcementState:
        now_utc = self.time_engine.trusted_utc()
        local_dt = self.time_engine.trusted_local()
        ldate = local_dt.date().isoformat()

        # 1. Parent Pause mode (2h)
        if self._pause_until and now_utc < self._pause_until:
            return EnforcementState(
                mode="PAUSED",
                remaining_sec=int((self._pause_until - now_utc).total_seconds()),
                reason="Phụ huynh đang tạm nghỉ kiểm soát (2 giờ)",
                actor=self.policy.updated_by_name,
            )

        # 2. Manual LOCK command / Tray-kill lock (immediate, no grace)
        if self._manual_locked:
            return EnforcementState(
                mode="LOCKED",
                remaining_sec=0,
                reason=self._manual_lock_reason or "Phụ huynh đã khóa máy từ xa",
                actor=self.policy.updated_by_name,
            )

        # 3. Offline expiry policy (ADR-06: fallback to safe 6-11 defaults after N=7 days)
        offline_expired = self._is_offline_expired()
        is_weekend = local_dt.weekday() >= 5
        if offline_expired:
            daily_quota_sec = EXPIRED_DEFAULT_WEEKDAY_MIN * 60
        else:
            daily_quota_sec = (
                self.policy.weekend_quota_min if is_weekend else self.policy.weekday_quota_min
            ) * 60

        usage_total = self.db.get_usage(ldate, "TOTAL")
        used_sec = usage_total["used_sec"]
        leased_sec = usage_total["leased_sec"]
        effective_total = daily_quota_sec + self._manual_override_sec
        if leased_sec > 0 and offline_expired:
            effective_total = min(effective_total, used_sec + leased_sec)

        quota_rem = effective_total - used_sec

        # Category budgets (NÊN CÓ)
        bucket_rem: dict[str, int] = {}
        active_cat_rem: int | None = None
        for cat, mins in (self.policy.category_budgets_min or {}).items():
            u = self.db.get_usage(ldate, cat.upper())["used_sec"]
            rem = max(0, mins * 60 - u)
            bucket_rem[cat] = rem
            if cat == current_app_category:
                active_cat_rem = rem

        # 4. Schedule check (7x48)
        sched = self.policy.schedule_336
        sched_rem = self._seconds_until_blocked_slot(local_dt, sched)

        candidates = [quota_rem]
        if active_cat_rem is not None:
            candidates.append(active_cat_rem)
        if sched_rem is not None:
            candidates.append(sched_rem)
        effective_rem = min(candidates)

        # Check immediate schedule block without grace ONLY if policy was just edited into a blocked slot,
        # otherwise use 60-second grace period (ADR-09).
        if effective_rem <= 0:
            if self._grace_started_at is None:
                self._grace_started_at = now_utc
            grace_elapsed = int((now_utc - self._grace_started_at).total_seconds())
            if grace_elapsed < 60:
                reason = "Ngoài khung giờ cho phép" if sched_rem == 0 else "Đã hết hạn mức thời gian"
                return EnforcementState(
                    mode="GRACE",
                    remaining_sec=0,
                    bucket_remaining=bucket_rem,
                    reason=reason,
                    actor=self.policy.updated_by_name,
                    grace_seconds_left=60 - grace_elapsed,
                    offline_expired=offline_expired,
                )
            reason = "Ngoài khung giờ cho phép" if sched_rem == 0 else "Đã hết thời gian sử dụng hôm nay"
            return EnforcementState(
                mode="LOCKED",
                remaining_sec=0,
                bucket_remaining=bucket_rem,
                reason=reason,
                actor=self.policy.updated_by_name,
                offline_expired=offline_expired,
            )

        self._grace_started_at = None

        # Warnings at 10, 5, 1 minutes (only thresholds smaller than total quota)
        warn_lvl = None
        mode = "ACTIVE"
        for mins in (1, 5, 10):
            if effective_rem <= mins * 60 and daily_quota_sec > mins * 60:
                mode = f"WARN_{mins}"
                if (ldate, mins) not in self._last_warn_sent:
                    self._last_warn_sent.add((ldate, mins))
                    warn_lvl = mins
                break

        return EnforcementState(
            mode=mode,
            remaining_sec=effective_rem,
            bucket_remaining=bucket_rem,
            reason="Đang hoạt động bình thường",
            actor=self.policy.updated_by_name,
            warning_level=warn_lvl,
            offline_expired=offline_expired,
        )
