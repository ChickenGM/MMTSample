"""Monotonic Time Engine & Active Screen-time Counter (F1, M6, ADR-07, ADR-12)."""

from __future__ import annotations

import time
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Callable
from zoneinfo import ZoneInfo

from agent.service.local_db import AgentLocalDB

IDLE_THRESHOLD_SEC = 300  # 5 minutes per F1 spec


@dataclass
class ClockTamperEvent:
    reason: str
    delta_sec: int
    observed_sys_utc: str
    trusted_utc: str


class TimeEngine:
    """Maintains tamper-resistant trusted UTC time using monotonic clock & server reconciliation."""

    def __init__(
        self,
        local_db: AgentLocalDB,
        tz_name: str = "Asia/Ho_Chi_Minh",
        mono_fn: Callable[[], float] = time.monotonic,
        sys_utc_fn: Callable[[], datetime] | None = None,
        skew_threshold_sec: int = 120,
    ) -> None:
        self.db = local_db
        self.tz_name = tz_name
        self._mono = mono_fn
        self._sys_utc = sys_utc_fn or (lambda: datetime.now(timezone.utc))
        self.skew_threshold_sec = skew_threshold_sec
        self.boot_id = str(uuid.uuid4())

        st = self.db.load_time_state()
        now_mono = self._mono()
        sys_now = self._sys_utc()
        if st:
            saved_utc = datetime.fromisoformat(st["last_trusted_utc"])
            if saved_utc.tzinfo is None:
                saved_utc = saved_utc.replace(tzinfo=timezone.utc)
            # Never allow trusted time to move backwards across reboots
            self._base_trusted_utc = max(saved_utc, sys_now)
            self._base_mono = now_mono
            self._last_sys_utc = sys_now
        else:
            self._base_trusted_utc = sys_now
            self._base_mono = now_mono
            self._last_sys_utc = sys_now
            self._persist()

    def _persist(self, skew: int = 0) -> None:
        self.db.save_time_state(
            self.trusted_utc().isoformat(),
            self._mono(),
            self.boot_id,
            skew,
            self.tz_name,
        )

    def trusted_utc(self) -> datetime:
        elapsed = max(0.0, self._mono() - self._base_mono)
        return self._base_trusted_utc + timedelta(seconds=elapsed)

    def trusted_local(self) -> datetime:
        try:
            tz = ZoneInfo(self.tz_name)
        except Exception:
            tz = timezone.utc
        return self.trusted_utc().astimezone(tz)

    def trusted_local_date(self) -> str:
        return self.trusted_local().date().isoformat()

    def reconcile_with_server(self, server_utc: datetime) -> ClockTamperEvent | None:
        if server_utc.tzinfo is None:
            server_utc = server_utc.replace(tzinfo=timezone.utc)
        sys_now = self._sys_utc()
        skew = int((sys_now - server_utc).total_seconds())
        # Anchor trusted clock strictly to server UTC
        self._base_trusted_utc = server_utc
        self._base_mono = self._mono()
        self._last_sys_utc = sys_now
        self._persist(skew=skew)

        if abs(skew) > self.skew_threshold_sec:
            return ClockTamperEvent(
                reason="system_clock_skew_from_server",
                delta_sec=skew,
                observed_sys_utc=sys_now.isoformat(),
                trusted_utc=server_utc.isoformat(),
            )
        return None

    def check_local_clock_tamper(self) -> ClockTamperEvent | None:
        """Detect backward or forward jumps in system wall clock vs monotonic delta (TB-01)."""
        sys_now = self._sys_utc()
        trusted_now = self.trusted_utc()
        delta = int((sys_now - trusted_now).total_seconds())
        self._last_sys_utc = sys_now
        if abs(delta) > self.skew_threshold_sec:
            reason = "clock_moved_backward" if delta < 0 else "clock_moved_forward"
            return ClockTamperEvent(
                reason=reason,
                delta_sec=delta,
                observed_sys_utc=sys_now.isoformat(),
                trusted_utc=trusted_now.isoformat(),
            )
        return None


class ActiveTimeCounter:
    """Counts real active screen time with <= +-30s/hr drift and 5-min idle exclusion (ADR-12)."""

    def __init__(self, idle_threshold_sec: int = IDLE_THRESHOLD_SEC) -> None:
        self.idle_threshold_sec = idle_threshold_sec
        self._pending_unconfirmed_sec: int = 0
        self._was_idle_excluded: bool = False

    def tick(
        self,
        delta_sec: int,
        *,
        session_locked: bool,
        idle_sec: int,
        media_active: bool = False,
        fullscreen: bool = False,
        paused: bool = False,
    ) -> int:
        """Advance counter by delta_sec; return net billable seconds (may be negative on retroactive idle trim)."""
        if delta_sec <= 0 or session_locked or paused:
            self._pending_unconfirmed_sec = 0
            return 0

        effectively_active = (idle_sec < self.idle_threshold_sec) or media_active or fullscreen
        if effectively_active:
            if idle_sec > 0 and not media_active and not fullscreen:
                self._pending_unconfirmed_sec = min(self.idle_threshold_sec, idle_sec)
            else:
                self._pending_unconfirmed_sec = 0
            self._was_idle_excluded = False
            return delta_sec

        # Just crossed idle threshold -> retroactively deduct pending idle window (MT-18 / ADR-12)
        if not self._was_idle_excluded:
            self._was_idle_excluded = True
            refund = self._pending_unconfirmed_sec
            self._pending_unconfirmed_sec = 0
            return -refund
        return 0
