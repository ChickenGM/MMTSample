"""TV2 Unit Tests: State machine, idle counter, renamed executable SHA-256, clock tamper, outbox, uninstall."""

from __future__ import annotations

import shutil
from datetime import datetime, timedelta, timezone
from pathlib import Path

from agent.service.app_controller import AppController
from agent.service.local_db import AgentLocalDB
from agent.service.state_machine import EXPIRED_DEFAULT_WEEKDAY_MIN, PolicyEnforcer
from agent.service.time_engine import ActiveTimeCounter, TimeEngine
from agent.service.uninstaller import LegalUninstaller
from agent.service.watchdog import TrayWatchdog
from common.contracts.schemas import AppRuleItem, PolicyBody
from common.crypto.ed25519 import generate_ed25519_keypair, sign_policy


class FakeClock:
    def __init__(self, start_utc: datetime) -> None:
        self.mono = 1000.0
        self.sys_utc = start_utc

    def get_mono(self) -> float:
        return self.mono

    def get_sys(self) -> datetime:
        return self.sys_utc

    def advance(self, seconds: float) -> None:
        self.mono += seconds
        self.sys_utc += timedelta(seconds=seconds)


def _signed_env(priv: str, dev_id: str, epoch: int, ver: int, body: PolicyBody, exp: datetime) -> dict:
    bdict = body.model_dump()
    bh, sig = sign_policy(priv, dev_id, epoch, ver, exp, bdict)
    return {
        "policy_id": "pol-1",
        "child_id": "child-1",
        "device_id": dev_id,
        "epoch": epoch,
        "version": ver,
        "expires_at": exp.isoformat().replace("+00:00", "Z"),
        "body": bdict,
        "body_sha256": bh,
        "signature": sig,
    }


def test_state_machine_warnings_grace_and_lock(tmp_path: Path):
    db = AgentLocalDB(tmp_path / "agent.db")
    clk = FakeClock(datetime(2026, 11, 24, 3, 0, tzinfo=timezone.utc))  # Tuesday 10:00 VN
    te = TimeEngine(db, mono_fn=clk.get_mono, sys_utc_fn=clk.get_sys)
    priv, pub = generate_ed25519_keypair()
    enf = PolicyEnforcer(db, te, server_pub_b64=pub)

    body = PolicyBody(weekday_quota_min=20, updated_by_name="Mẹ Lan")
    env = _signed_env(priv, "dev-1", 1, 1, body, clk.sys_utc + timedelta(days=7))
    assert enf.apply_signed_policy(env) == (True, "applied")

    ldate = te.trusted_local_date()
    db.add_usage(ldate, "TOTAL", 10 * 60)  # 10m left
    st = enf.evaluate()
    assert st.mode == "WARN_10"
    assert st.warning_level == 10

    db.add_usage(ldate, "TOTAL", 5 * 60)  # 5m left
    assert enf.evaluate().mode == "WARN_5"

    db.add_usage(ldate, "TOTAL", 4 * 60)  # 1m left
    assert enf.evaluate().mode == "WARN_1"

    db.add_usage(ldate, "TOTAL", 60)  # 0m left -> GRACE 60s
    st_grace = enf.evaluate()
    assert st_grace.mode == "GRACE"
    assert st_grace.grace_seconds_left == 60

    clk.advance(61)
    assert enf.evaluate().mode == "LOCKED"
    db.close()


def test_state_machine_schedule_block_and_offline_expiry(tmp_path: Path):
    db = AgentLocalDB(tmp_path / "agent.db")
    clk = FakeClock(datetime(2026, 11, 24, 3, 0, tzinfo=timezone.utc))
    te = TimeEngine(db, mono_fn=clk.get_mono, sys_utc_fn=clk.get_sys)
    priv, pub = generate_ed25519_keypair()
    enf = PolicyEnforcer(db, te, server_pub_b64=pub)

    # Allow all EXCEPT Tuesday 10:00 slot -> immediate grace then lock
    sched = list("1" * 336)
    sched[1 * 48 + 10 * 2] = "0"
    body = PolicyBody(weekday_quota_min=180, schedule_336="".join(sched), offline_grace_days=7)
    env = _signed_env(priv, "dev-1", 1, 1, body, clk.sys_utc + timedelta(days=10))
    enf.apply_signed_policy(env)
    assert enf.evaluate().mode == "GRACE"
    clk.advance(61)
    assert enf.evaluate().mode == "LOCKED"

    # After N=7 days offline -> fallback to EXPIRED safe 90m quota
    sched[1 * 48 + 10 * 2] = "1"
    body2 = PolicyBody(weekday_quota_min=300, schedule_336="".join(sched), offline_grace_days=7)
    enf.apply_signed_policy(_signed_env(priv, "dev-1", 1, 2, body2, clk.sys_utc + timedelta(days=30)))
    clk.advance(8 * 86400)
    st_exp = enf.evaluate()
    assert st_exp.offline_expired is True
    assert st_exp.remaining_sec == EXPIRED_DEFAULT_WEEKDAY_MIN * 60
    db.close()


def test_active_time_counter_idle_exclusion_and_media(tmp_path: Path):
    counter = ActiveTimeCounter(idle_threshold_sec=300)
    total = 0
    # 20 min active
    for _ in range(20):
        total += counter.tick(60, session_locked=False, idle_sec=0)
    assert total == 1200

    # 6 min idle -> first 4 min counted tentatively, crossing 5 min refunds them
    for idle in (60, 120, 180, 240, 300, 360):
        total += counter.tick(60, session_locked=False, idle_sec=idle)
    assert total == 1200

    # Watching fullscreen video without mouse input STILL counts (ADR-12)
    for _ in range(5):
        total += counter.tick(60, session_locked=False, idle_sec=600, fullscreen=True)
    assert total == 1500


def test_renamed_notepad_detected_by_sha256_and_protected_system(tmp_path: Path):
    notepad = Path(r"C:\Windows\System32\notepad.exe")
    if not notepad.exists():
        sample = tmp_path / "orig.exe"
        sample.write_bytes(b"MZ" + b"OPEN_GUARD_SAMPLE_EXE" * 20)
        src = sample
    else:
        src = notepad

    renamed = tmp_path / "game.exe"
    shutil.copy2(src, renamed)

    ctrl = AppController()
    orig_id = ctrl.identify_path(str(src), proc_name=src.name, pid=1111)
    ren_id = ctrl.identify_path(str(renamed), proc_name="game.exe", pid=2222)
    assert orig_id.sha256 == ren_id.sha256

    policy = PolicyBody(
        app_rules=[AppRuleItem(name="notepad.exe", sha256=orig_id.sha256, action="BLOCK", reason="Chặn thử nghiệm")]
    )
    blocked = ctrl.scan_and_enforce(policy, terminate=False, extra_identities=[ren_id])
    assert len(blocked) == 1
    assert blocked[0]["sha256"] == orig_id.sha256

    # Protected system binary in C:\Windows\System32 must never be blocked
    exp_id = ctrl.identify_path(r"C:\Windows\System32\explorer.exe", proc_name="explorer.exe", pid=9999)
    exp_id.is_protected = True
    pol_bad = PolicyBody(app_rules=[AppRuleItem(name="explorer.exe", action="BLOCK")])
    assert ctrl.scan_and_enforce(pol_bad, terminate=False, extra_identities=[exp_id]) == []


def test_clock_tamper_backward_3h_and_forward_1day(tmp_path: Path):
    db = AgentLocalDB(tmp_path / "agent.db")
    clk = FakeClock(datetime(2026, 11, 24, 8, 0, tzinfo=timezone.utc))
    te = TimeEngine(db, mono_fn=clk.get_mono, sys_utc_fn=clk.get_sys)
    orig_date = te.trusted_local_date()

    # Child turns system clock backward by 3 hours
    clk.sys_utc -= timedelta(hours=3)
    ev_back = te.check_local_clock_tamper()
    assert ev_back is not None
    assert ev_back.reason == "clock_moved_backward"
    assert te.trusted_local_date() == orig_date

    # Child turns system clock forward by 1 day to reset daily quota
    clk.sys_utc += timedelta(hours=27)
    ev_fwd = te.check_local_clock_tamper()
    assert ev_fwd is not None
    assert ev_fwd.reason == "clock_moved_forward"
    assert te.trusted_local_date() == orig_date
    db.close()


def test_outbox_and_tombstone(tmp_path: Path):
    db = AgentLocalDB(tmp_path / "agent.db")
    db.enqueue_event("e1", "usage", {"event_id": "e1"}, "2026-11-24T10:00:00+00:00")
    db.enqueue_event("e2", "usage", {"event_id": "e2"}, "2026-11-24T12:00:00+00:00")
    assert len(db.pending_outbox()) == 2
    removed = db.apply_tombstone("2026-11-24T11:00:00+00:00")
    assert removed == 1
    rem = db.pending_outbox()
    assert [r["event_id"] for r in rem] == ["e2"]
    db.close()


def test_watchdog_locks_after_repeated_tray_kills():
    wd = TrayWatchdog(max_kills=3, window_sec=600)
    assert wd.record_tray_terminated(100.0) is False
    assert wd.record_tray_terminated(110.0) is False
    assert wd.record_tray_terminated(120.0) is False
    assert wd.record_tray_terminated(130.0) is True


def test_legal_uninstaller_offline_scrypt_and_backoff(tmp_path: Path):
    db = AgentLocalDB(tmp_path / "agent.db")
    un = LegalUninstaller(db)
    un.set_parent_uninstall_password("OpenGuard2026!")

    r1 = un.attempt_uninstall("wrong1", apply_system_cleanup=False)
    assert not r1.ok and r1.backoff_sec == 2
    r2 = un.attempt_uninstall("wrong2", apply_system_cleanup=False)
    assert not r2.ok and r2.backoff_sec == 4

    ok = un.attempt_uninstall("OpenGuard2026!", apply_system_cleanup=False)
    assert ok.ok is True
    db.close()
