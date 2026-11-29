"""Tray UI watchdog: restarts Tray in active user session, locks after repeated kills (ADR-03)."""

from __future__ import annotations

import subprocess
import sys
import time
from collections import deque
from pathlib import Path


class TrayWatchdog:
    """Tracks Tray UI presence and repeated termination attempts."""

    def __init__(self, max_kills: int = 3, window_sec: int = 600, tray_cmd: list[str] | None = None) -> None:
        self.max_kills = max_kills
        self.window_sec = window_sec
        self.tray_cmd = tray_cmd or [sys.executable, "-m", "agent.tray.tray_app"]
        self._kill_timestamps: deque[float] = deque()
        self._proc: subprocess.Popen | None = None

    def record_tray_terminated(self, now_mono: float | None = None) -> bool:
        """Record an unexpected Tray exit. Returns True if threshold exceeded (trigger LOCKED)."""
        now = now_mono if now_mono is not None else time.monotonic()
        cutoff = now - self.window_sec
        while self._kill_timestamps and self._kill_timestamps[0] < cutoff:
            self._kill_timestamps.popleft()
        self._kill_timestamps.append(now)
        return len(self._kill_timestamps) > self.max_kills

    def ensure_tray_running(self) -> bool:
        """Launch or relaunch Tray process in interactive session."""
        if self._proc and self._proc.poll() is None:
            return False
        try:
            creation_flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
            self._proc = subprocess.Popen(
                self.tray_cmd,
                cwd=str(Path(__file__).resolve().parents[2]),
                creationflags=creation_flags,
            )
            return True
        except Exception:
            return False

    def stop_tray(self) -> None:
        if self._proc and self._proc.poll() is None:
            self._proc.terminate()
