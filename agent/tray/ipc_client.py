"""Tray IPC client, Windows GetLastInputInfo idle detector, and fullscreen check."""

from __future__ import annotations

import ctypes
import ctypes.wintypes as wintypes
import json
import os
import socket
import sys
from pathlib import Path
from typing import Any


class _LASTINPUTINFO(ctypes.Structure):
    _fields_ = [("cbSize", wintypes.UINT), ("dwTime", wintypes.DWORD)]


def get_windows_idle_seconds() -> int:
    """Return seconds since last keyboard/mouse input via GetLastInputInfo."""
    if sys.platform != "win32":
        return 0
    try:
        lii = _LASTINPUTINFO()
        lii.cbSize = ctypes.sizeof(_LASTINPUTINFO)
        if ctypes.windll.user32.GetLastInputInfo(ctypes.byref(lii)):
            tick = ctypes.windll.kernel32.GetTickCount()
            return max(0, (tick - lii.dwTime) // 1000)
    except Exception:
        pass
    return 0


def is_foreground_fullscreen() -> bool:
    """Detect whether active window covers primary screen (video/lesson fullscreen check per ADR-12)."""
    if sys.platform != "win32":
        return False
    try:
        user32 = ctypes.windll.user32
        hwnd = user32.GetForegroundWindow()
        if not hwnd:
            return False
        rect = wintypes.RECT()
        user32.GetWindowRect(hwnd, ctypes.byref(rect))
        sw = user32.GetSystemMetrics(0)
        sh = user32.GetSystemMetrics(1)
        return (rect.right - rect.left) >= sw and (rect.bottom - rect.top) >= sh
    except Exception:
        return False


def load_child_strings() -> dict[str, Any]:
    path = Path(__file__).resolve().parents[2] / "common" / "i18n" / "strings.vi.json"
    return json.loads(path.read_text(encoding="utf-8"))


class TrayIPCClient:
    """JSON-lines IPC client talking to Agent Service Host."""

    def __init__(self, host: str = "127.0.0.1", port: int = 0) -> None:
        self.host = host
        self.port = port
        self._sock: socket.socket | None = None

    def connect(self) -> bool:
        if self.port <= 0:
            return False
        try:
            self._sock = socket.create_connection((self.host, self.port), timeout=3.0)
            self.send({"kind": "hello", "pid": os.getpid(), "session_id": 1})
            return True
        except Exception:
            self._sock = None
            return False

    def send(self, msg: dict[str, Any]) -> None:
        if not self._sock:
            return
        try:
            self._sock.sendall((json.dumps(msg, ensure_ascii=False) + "\n").encode("utf-8"))
        except Exception:
            self.close()

    def send_idle_report(self, win_user: str = "kid") -> None:
        self.send(
            {
                "kind": "idle.report",
                "idle_sec": get_windows_idle_seconds(),
                "media_active": False,
                "fullscreen": is_foreground_fullscreen(),
                "win_user": win_user,
            }
        )

    def close(self) -> None:
        if self._sock:
            try:
                self._sock.close()
            except Exception:
                pass
            self._sock = None
