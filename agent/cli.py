"""Command-line entry point for OpenGuard Kids Agent (enroll, run, status, uninstall)."""

from __future__ import annotations

import argparse
import asyncio
import getpass
import hashlib
import os
import uuid
from pathlib import Path

from agent.service.host import AgentServiceHost
from agent.service.local_db import AgentLocalDB
from agent.service.state_machine import PolicyEnforcer
from agent.service.sync_client import SyncClient
from agent.service.time_engine import TimeEngine
from agent.service.uninstaller import LegalUninstaller
from agent.service.win_service import DEFAULT_PROGRAMDATA_DIR


def get_device_fingerprint() -> str:
    raw = f"{os.environ.get('COMPUTERNAME', 'pc')}-{uuid.getnode()}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="ogk-agent", description="OpenGuard Kids Agent CLI")
    parser.add_argument("--data-dir", default=str(DEFAULT_PROGRAMDATA_DIR))
    parser.add_argument("--server", default="http://127.0.0.1:8443")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_enroll = sub.add_parser("enroll", help="Ghép đôi thiết bị bằng mã 8 ký tự")
    p_enroll.add_argument("code")
    p_enroll.add_argument("--name", default=os.environ.get("COMPUTERNAME", "Windows-PC"))

    p_run = sub.add_parser("run", help="Chạy agent ở chế độ console")
    p_run.add_argument("--dns-port", type=int, default=53)
    p_run.add_argument("--manage-network", action="store_true")

    sub.add_parser("status", help="Xem trạng thái cục bộ của agent")

    p_uninst = sub.add_parser("uninstall", help="Gỡ cài đặt hợp pháp bằng mật khẩu phụ huynh")
    p_uninst.add_argument("--password", default="")

    args = parser.parse_args(argv)
    data_dir = Path(args.data_dir)

    if args.cmd == "enroll":
        db = AgentLocalDB(data_dir / "agent_cache.db")
        te = TimeEngine(db)
        enf = PolicyEnforcer(db, te)
        client = SyncClient(args.server, db, te, enf)
        res = asyncio.run(client.enroll(args.code, get_device_fingerprint(), args.name))
        print(f"Đã ghép đôi thành công! device_id={res['device_id']}")
        db.close()
        return 0

    if args.cmd == "run":
        host = AgentServiceHost(
            data_dir=data_dir,
            server_url=args.server,
            dns_port=args.dns_port,
            console_mode=True,
            manage_system_network=args.manage_network,
        )
        stop_ev = asyncio.Event()
        try:
            asyncio.run(host.run(stop_ev))
        except KeyboardInterrupt:
            stop_ev.set()
        return 0

    if args.cmd == "status":
        db = AgentLocalDB(data_dir / "agent_cache.db")
        pol = db.load_policy()
        print("device_id:", db.get_secret("device_id"))
        print("policy_version:", pol["version"] if pol else "none")
        db.close()
        return 0

    if args.cmd == "uninstall":
        pwd = args.password or getpass.getpass("Nhập mật khẩu phụ huynh để gỡ cài đặt: ")
        db = AgentLocalDB(data_dir / "agent_cache.db")
        un = LegalUninstaller(db, data_dir / "dns_backup.json")
        res = un.attempt_uninstall(pwd, apply_system_cleanup=True)
        db.close()
        if res.ok:
            print("Đã gỡ cài đặt hợp pháp và khôi phục DNS.")
            return 0
        print(f"Từ chối gỡ cài đặt ({res.reason}), chờ {res.backoff_sec}s.")
        return 1

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
