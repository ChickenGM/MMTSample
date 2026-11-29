"""Application Controller: SHA-256 + PE metadata + Authenticode + protected system processes (F2)."""

from __future__ import annotations

import hashlib
import os
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable

import psutil

from common.contracts.schemas import AppRuleItem, PolicyBody

PROTECTED_SYSTEM_PROCESSES = {
    "system",
    "idle",
    "smss.exe",
    "csrss.exe",
    "wininit.exe",
    "services.exe",
    "lsass.exe",
    "svchost.exe",
    "winlogon.exe",
    "explorer.exe",
    "dwm.exe",
    "taskmgr.exe",
    "conhost.exe",
    "sihost.exe",
    "ctfmon.exe",
    "runtimebroker.exe",
}


@dataclass
class AppIdentity:
    pid: int
    proc_name: str
    exe_path: str
    sha256: str
    pe_original_name: str
    publisher: str
    is_protected: bool


def compute_file_sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while chunk := f.read(65536):
            h.update(chunk)
    return h.hexdigest()


def extract_pe_original_filename(path: Path) -> str:
    """Lightweight read of PE VersionInfo OriginalFilename (fallback when renamed, e.g., notepad.exe -> game.exe)."""
    try:
        data = path.read_bytes()
        if data[:2] != b"MZ":
            return ""
        marker = "OriginalFilename".encode("utf-16-le")
        idx = data.find(marker)
        if idx == -1:
            return ""
        # Skip marker + null padding to read UTF-16LE value
        start = idx + len(marker)
        while start + 1 < len(data) and data[start : start + 2] == b"\x00\x00":
            start += 2
        end = start
        while end + 1 < len(data) and data[end : end + 2] != b"\x00\x00":
            end += 2
        val = data[start:end].decode("utf-16-le", errors="ignore").strip()
        if val and len(val) < 120:
            return val
    except Exception:
        pass
    return ""


def get_authenticode_publisher(path: Path) -> str:
    """Query Windows Authenticode signer subject if available (cached by caller)."""
    if sys.platform != "win32":
        return ""
    try:
        # Lightweight check: only run for non-Windows system paths when needed
        p_str = str(path).replace("'", "''")
        res = subprocess.run(
            [
                "powershell",
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                f"(Get-AuthenticodeSignature -FilePath '{p_str}').SignerCertificate.Subject",
            ],
            capture_output=True,
            text=True,
            timeout=3,
        )
        return res.stdout.strip()
    except Exception:
        return ""


class AppController:
    """Identifies running processes by SHA-256 + PE OriginalFilename + Publisher + Name and enforces rules."""

    def __init__(self, check_authenticode: bool = False) -> None:
        self.check_authenticode = check_authenticode
        self._hash_cache: dict[tuple[str, int, int], tuple[str, str, str]] = {}

    def identify_path(self, exe_path: str, proc_name: str = "", pid: int = 0) -> AppIdentity:
        p = Path(exe_path) if exe_path else None
        sha = ""
        orig = ""
        pub = ""
        if p and p.exists() and p.is_file():
            st = p.stat()
            cache_key = (str(p), st.st_size, int(st.st_mtime))
            if cache_key in self._hash_cache:
                sha, orig, pub = self._hash_cache[cache_key]
            else:
                sha = compute_file_sha256(p)
                orig = extract_pe_original_filename(p)
                if self.check_authenticode:
                    pub = get_authenticode_publisher(p)
                self._hash_cache[cache_key] = (sha, orig, pub)

        pname = (proc_name or (p.name if p else "")).lower()
        # Only truly protected if living inside Windows system directories (TB-15)
        is_sys_dir = False
        if p:
            p_low = str(p).lower()
            is_sys_dir = ("\\windows\\" in p_low) or ("/windows/" in p_low)
        is_prot = (pname in PROTECTED_SYSTEM_PROCESSES and is_sys_dir) or pid in {0, 4, os.getpid()}
        return AppIdentity(
            pid=pid,
            proc_name=pname,
            exe_path=exe_path,
            sha256=sha,
            pe_original_name=orig,
            publisher=pub,
            is_protected=is_prot,
        )

    def match_rule(self, ident: AppIdentity, policy: PolicyBody) -> tuple[str, AppRuleItem | None]:
        """Return (action, matched_rule). Checks ALLOW first, then BLOCK (ADR-08).
        Never blocks protected Windows system executables (TB-17).
        """
        if ident.is_protected:
            return "ALLOW", None

        def _matches(rule: AppRuleItem) -> bool:
            if rule.sha256 and ident.sha256 and rule.sha256.lower() == ident.sha256.lower():
                return True
            if rule.publisher and ident.publisher and rule.publisher.lower() in ident.publisher.lower():
                return True
            rname = rule.name.strip().lower()
            if rname and (
                rname == ident.proc_name
                or (ident.pe_original_name and rname == ident.pe_original_name.lower())
            ):
                return True
            return False

        for r in policy.app_rules:
            if r.action == "ALLOW" and _matches(r):
                return "ALLOW", r
        for r in policy.app_rules:
            if r.action == "BLOCK" and _matches(r):
                return "BLOCK", r
        return "ALLOW", None

    def scan_and_enforce(
        self,
        policy: PolicyBody,
        terminate: bool = True,
        extra_identities: Iterable[AppIdentity] | None = None,
    ) -> list[dict]:
        """Inspect active processes (or supplied test identities), return blocked events."""
        blocked: list[dict] = []
        items: list[AppIdentity] = list(extra_identities or [])
        if extra_identities is None:
            for proc in psutil.process_iter(["pid", "name", "exe"]):
                try:
                    info = proc.info
                    exe = info.get("exe") or ""
                    if not exe:
                        continue
                    items.append(self.identify_path(exe, info.get("name") or "", int(info["pid"])))
                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    continue

        for ident in items:
            action, rule = self.match_rule(ident, policy)
            if action == "BLOCK" and rule is not None:
                if terminate and ident.pid > 0 and ident.pid != os.getpid():
                    self._graceful_then_kill(ident.pid)
                blocked.append(
                    {
                        "pid": ident.pid,
                        "subject": ident.pe_original_name or ident.proc_name,
                        "proc_name": ident.proc_name,
                        "sha256": ident.sha256,
                        "rule_name": rule.name,
                        "reason": rule.reason,
                        "actor": policy.updated_by_name,
                    }
                )
        return blocked

    @staticmethod
    def _graceful_then_kill(pid: int) -> None:
        try:
            p = psutil.Process(pid)
            p.terminate()
            try:
                p.wait(timeout=1.5)
            except psutil.TimeoutExpired:
                p.kill()
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            pass
