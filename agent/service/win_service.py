"""Windows Service wrapper (pywin32) + SCM Recovery + ProgramData ACL helper."""

from __future__ import annotations

import asyncio
import subprocess
import sys
from pathlib import Path

DEFAULT_PROGRAMDATA_DIR = Path(r"C:\ProgramData\OGK")


def configure_programdata_acl(target_dir: Path = DEFAULT_PROGRAMDATA_DIR) -> bool:
    """Restrict ProgramData\\OGK write access to LocalSystem and Administrators only (F5)."""
    target_dir.mkdir(parents=True, exist_ok=True)
    if sys.platform != "win32":
        return False
    res = subprocess.run(
        [
            "icacls",
            str(target_dir),
            "/inheritance:r",
            "/grant:r",
            "SYSTEM:(OI)(CI)F",
            "/grant:r",
            "Administrators:(OI)(CI)F",
            "/grant:r",
            "Users:(OI)(CI)R",
        ],
        capture_output=True,
        text=True,
    )
    return res.returncode == 0


def configure_scm_recovery(service_name: str = "OpenGuardKidsAgent") -> bool:
    """Configure Windows SCM Recovery Options to auto-restart service after 5 seconds."""
    if sys.platform != "win32":
        return False
    res = subprocess.run(
        ["sc", "failure", service_name, "reset=", "86400", "actions=", "restart/5000/restart/5000/restart/10000"],
        capture_output=True,
        text=True,
    )
    return res.returncode == 0


try:
    import servicemanager
    import win32event
    import win32service
    import win32serviceutil

    class OpenGuardKidsService(win32serviceutil.ServiceFramework):
        _svc_name_ = "OpenGuardKidsAgent"
        _svc_display_name_ = "OpenGuard Kids Companion Agent"
        _svc_description_ = "Quản lý thời gian sử dụng máy tính và lọc web minh bạch cho trẻ em."

        def __init__(self, args):
            super().__init__(args)
            self.stop_event = win32event.CreateEvent(None, 0, 0, None)
            self._async_stop = asyncio.Event()

        def SvcStop(self):
            self.ReportServiceStatus(win32service.SERVICE_STOP_PENDING)
            win32event.SetEvent(self.stop_event)
            self._async_stop.set()

        def SvcDoRun(self):
            servicemanager.LogMsg(
                servicemanager.EVENTLOG_INFORMATION_TYPE,
                servicemanager.PYS_SERVICE_STARTED,
                (self._svc_name_, ""),
            )
            from agent.service.host import AgentServiceHost

            host = AgentServiceHost(data_dir=DEFAULT_PROGRAMDATA_DIR, dns_port=53, console_mode=False)
            asyncio.run(host.run(self._async_stop))

except Exception:
    OpenGuardKidsService = None  # Non-service/non-admin test environments
