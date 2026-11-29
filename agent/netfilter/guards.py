"""Windows network bypass guards: DoH/DoT blocking, browser policies, DNS IPv4/IPv6 lock & restore."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

DEFAULT_DOH_IPS = [
    "8.8.8.8",
    "8.8.4.4",
    "1.1.1.1",
    "1.0.0.1",
    "9.9.9.9",
    "149.112.112.112",
    "94.140.14.14",
    "94.140.15.15",
]


def _run_ps(cmd: str) -> tuple[int, str]:
    if sys.platform != "win32":
        return 1, "non-windows"
    proc = subprocess.run(
        ["powershell", "-NoProfile", "-NonInteractive", "-Command", cmd],
        capture_output=True,
        text=True,
        timeout=15,
    )
    return proc.returncode, (proc.stdout + proc.stderr).strip()


def snapshot_dns_interfaces(backup_path: Path) -> list[dict]:
    """Snapshot current IPv4/IPv6 DNS settings for active adapters before setting 127.0.0.1 / ::1."""
    rc, out = _run_ps(
        "Get-DnsClientServerAddress | Where-Object {$_.InterfaceAlias -notlike '*Loopback*'} | "
        "Select-Object InterfaceIndex, InterfaceAlias, AddressFamily, ServerAddresses | ConvertTo-Json -Compress"
    )
    if rc != 0 or not out:
        return []
    data = json.loads(out)
    if isinstance(data, dict):
        data = [data]
    backup_path.parent.mkdir(parents=True, exist_ok=True)
    backup_path.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
    return data


def apply_local_dns_all_interfaces() -> bool:
    """Point IPv4 & IPv6 DNS of active adapters to 127.0.0.1 and ::1 (requires Admin)."""
    rc, _ = _run_ps(
        "Get-NetAdapter | Where-Object {$_.Status -eq 'Up'} | ForEach-Object { "
        "Set-DnsClientServerAddress -InterfaceIndex $_.ifIndex -ServerAddresses ('127.0.0.1','::1') }"
    )
    return rc == 0


def restore_dns_interfaces(backup_path: Path | None = None) -> bool:
    """Restore original DNS settings or reset to DHCP when stopping/uninstalling agent (TB-27)."""
    if backup_path and backup_path.exists():
        entries = json.loads(backup_path.read_text(encoding="utf-8"))
        ok = True
        for item in entries:
            idx = item.get("InterfaceIndex")
            addrs = item.get("ServerAddresses") or []
            if addrs:
                joined = ",".join(f"'{a}'" for a in addrs)
                rc, _ = _run_ps(f"Set-DnsClientServerAddress -InterfaceIndex {idx} -ServerAddresses @({joined})")
            else:
                rc, _ = _run_ps(f"Set-DnsClientServerAddress -InterfaceIndex {idx} -ResetServerAddresses")
            ok = ok and (rc == 0)
        return ok
    rc, _ = _run_ps(
        "Get-NetAdapter | Where-Object {$_.Status -eq 'Up'} | ForEach-Object { "
        "Set-DnsClientServerAddress -InterfaceIndex $_.ifIndex -ResetServerAddresses }"
    )
    return rc == 0


def verify_interface_dns_locked() -> list[str]:
    """Return list of adapter aliases whose DNS is NOT pointing to 127.0.0.1 / ::1."""
    rc, out = _run_ps(
        "Get-DnsClientServerAddress -AddressFamily IPv4 | Where-Object {$_.InterfaceAlias -notlike '*Loopback*' -and $_.ServerAddresses.Count -gt 0} | "
        "Select-Object InterfaceAlias, ServerAddresses | ConvertTo-Json -Compress"
    )
    if rc != 0 or not out:
        return []
    items = json.loads(out)
    if isinstance(items, dict):
        items = [items]
    tampered = []
    for item in items:
        addrs = item.get("ServerAddresses") or []
        if addrs and addrs[0] != "127.0.0.1":
            tampered.append(str(item.get("InterfaceAlias")))
    return tampered


def apply_browser_doh_policies() -> bool:
    """Disable DoH in Chrome and Edge via HKLM policies (requires Admin)."""
    if sys.platform != "win32":
        return False
    try:
        import winreg

        for subkey in (
            r"SOFTWARE\Policies\Google\Chrome",
            r"SOFTWARE\Policies\Microsoft\Edge",
        ):
            with winreg.CreateKey(winreg.HKEY_LOCAL_MACHINE, subkey) as k:
                winreg.SetValueEx(k, "DnsOverHttpsMode", 0, winreg.REG_SZ, "off")
        return True
    except Exception:
        return False


def remove_browser_doh_policies() -> bool:
    if sys.platform != "win32":
        return False
    try:
        import winreg

        for subkey in (
            r"SOFTWARE\Policies\Google\Chrome",
            r"SOFTWARE\Policies\Microsoft\Edge",
        ):
            try:
                with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, subkey, 0, winreg.KEY_SET_VALUE) as k:
                    winreg.DeleteValue(k, "DnsOverHttpsMode")
            except FileNotFoundError:
                pass
        return True
    except Exception:
        return False


def apply_firewall_dot_doh_rules() -> bool:
    """Create Windows Firewall outbound block rules for DoT (853) and known public DoH IPs (Admin)."""
    ips = ",".join(DEFAULT_DOH_IPS)
    cmd = (
        "New-NetFirewallRule -DisplayName 'OGK-Block-DoT-853' -Direction Outbound -Action Block "
        "-Protocol TCP -RemotePort 853 -ErrorAction SilentlyContinue | Out-Null; "
        f"New-NetFirewallRule -DisplayName 'OGK-Block-DoH-IPs' -Direction Outbound -Action Block "
        f"-Protocol TCP -RemotePort 443 -RemoteAddress {ips} -ErrorAction SilentlyContinue | Out-Null"
    )
    rc, _ = _run_ps(cmd)
    return rc == 0


def remove_firewall_dot_doh_rules() -> bool:
    cmd = (
        "Remove-NetFirewallRule -DisplayName 'OGK-Block-DoT-853','OGK-Block-DoH-IPs' "
        "-ErrorAction SilentlyContinue"
    )
    rc, _ = _run_ps(cmd)
    return rc == 0
