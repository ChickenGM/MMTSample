"""Legal uninstall handler with offline scrypt verifier, backoff, event logging, and DNS restore (F4)."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from agent.netfilter.guards import (
    remove_browser_doh_policies,
    remove_firewall_dot_doh_rules,
    restore_dns_interfaces,
)
from agent.service.local_db import AgentLocalDB
from common.crypto.passwords import create_offline_verifier, verify_offline_verifier


@dataclass
class UninstallResult:
    ok: bool
    reason: str
    backoff_sec: int = 0


class LegalUninstaller:
    """Verifies parent password offline (with progressive backoff) and restores machine network state."""

    def __init__(self, local_db: AgentLocalDB, dns_backup_path: Path | None = None) -> None:
        self.db = local_db
        self.dns_backup_path = dns_backup_path
        self._failed_attempts = 0

    def set_parent_uninstall_password(self, password: str) -> None:
        self.db.set_secret("uninstall_verifier", create_offline_verifier(password), machine_scope=True)

    def attempt_uninstall(self, password: str, apply_system_cleanup: bool = True) -> UninstallResult:
        stored = self.db.get_secret("uninstall_verifier")
        if not stored:
            return UninstallResult(ok=False, reason="missing_verifier", backoff_sec=0)

        if not verify_offline_verifier(password, stored):
            self._failed_attempts += 1
            backoff = min(300, 2 ** min(8, self._failed_attempts))
            return UninstallResult(ok=False, reason="invalid_password", backoff_sec=backoff)

        self._failed_attempts = 0
        if apply_system_cleanup:
            restore_dns_interfaces(self.dns_backup_path)
            remove_browser_doh_policies()
            remove_firewall_dot_doh_rules()
        return UninstallResult(ok=True, reason="uninstalled", backoff_sec=0)
