"""Agent Service Host orchestrating TimeEngine, PolicyEnforcer, AppController, NetFilter, IPC, Sync."""

from __future__ import annotations

import asyncio
from pathlib import Path
from typing import Any

from agent.netfilter.dns_proxy import LocalDNSProxy, NetFilterController
from agent.netfilter.guards import (
    apply_browser_doh_policies,
    apply_firewall_dot_doh_rules,
    apply_local_dns_all_interfaces,
    restore_dns_interfaces,
    snapshot_dns_interfaces,
    verify_interface_dns_locked,
)
from agent.service.app_controller import AppController
from agent.service.ipc_server import IPCServer
from agent.service.local_db import AgentLocalDB
from agent.service.state_machine import EnforcementState, PolicyEnforcer
from agent.service.sync_client import SyncClient
from agent.service.time_engine import ActiveTimeCounter, TimeEngine
from agent.service.watchdog import TrayWatchdog


class AgentServiceHost:
    """Assembles and runs all agent modules according to contracts C1-C7."""

    def __init__(
        self,
        data_dir: Path,
        server_url: str = "http://127.0.0.1:8443",
        dns_port: int = 53,
        ipc_port: int = 0,
        console_mode: bool = True,
        manage_system_network: bool = False,
    ) -> None:
        self.data_dir = data_dir
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.console_mode = console_mode
        self.manage_system_network = manage_system_network

        self.db = AgentLocalDB(self.data_dir / "agent_cache.db")
        self.time_engine = TimeEngine(self.db)
        self.counter = ActiveTimeCounter()
        pub_key = self.db.get_secret("server_ed25519_pub") or ""
        self.enforcer = PolicyEnforcer(self.db, self.time_engine, server_pub_b64=pub_key)

        self.netfilter = NetFilterController(LocalDNSProxy(listen_port=dns_port))
        self.app_controller = AppController()
        self.sync = SyncClient(server_url, self.db, self.time_engine, self.enforcer)
        self.ipc = IPCServer(on_message=self._handle_ipc_message)
        self.ipc_port = ipc_port
        self.watchdog = TrayWatchdog()

        self._idle_sec = 0
        self._media_active = False
        self._fullscreen = False
        self._session_locked = False
        self._last_state = EnforcementState()

        self.netfilter.on_event(self._on_dns_event)

    def _on_dns_event(self, ev: dict[str, Any]) -> None:
        ev_type = ev.get("type", "domain_query")
        subj = ev.get("subject", "")
        if not subj:
            return
        self.sync.enqueue_usage_event(ev_type, subj, 0)
        if ev_type == "blocked_domain":
            asyncio.create_task(
                self.ipc.broadcast(
                    {
                        "kind": "blocked",
                        "subject": subj,
                        "target_type": "DOMAIN",
                        "rule_name": ev.get("rule_name", ""),
                        "actor": ev.get("actor", "Phụ huynh"),
                        "reason": ev.get("reason", ""),
                    }
                )
            )

    def _handle_ipc_message(self, msg: dict[str, Any]) -> dict[str, Any] | None:
        kind = msg.get("kind")
        if kind == "idle.report":
            self._idle_sec = int(msg.get("idle_sec", 0))
            self._media_active = bool(msg.get("media_active", False))
            self._fullscreen = bool(msg.get("fullscreen", False))
            return {"kind": "ack"}
        if kind == "consent.child":
            asyncio.create_task(self._submit_child_consent(bool(msg.get("accepted", True)), msg.get("text_version", "1.0.0")))
            return {"kind": "ack"}
        if kind == "request.create":
            asyncio.create_task(self._submit_child_request(msg))
            return {"kind": "ack"}
        if kind == "ping":
            return {"kind": "pong", "mode": self._last_state.mode, "remaining_sec": self._last_state.remaining_sec}
        return None

    async def _submit_child_consent(self, accepted: bool, text_version: str) -> None:
        try:
            await self.sync._authed_request(
                "POST", "/api/v1/agent/consent", json={"accepted": accepted, "text_version": text_version}
            )
        except Exception:
            pass

    async def _submit_child_request(self, msg: dict[str, Any]) -> None:
        try:
            resp = await self.sync._authed_request(
                "POST",
                "/api/v1/agent/requests",
                json={
                    "kind": msg.get("req_kind", "MORE_TIME"),
                    "subject": msg.get("subject"),
                    "message": msg.get("message", ""),
                },
            )
            if resp.status_code == 201:
                data = resp.json()
                await self.ipc.broadcast({"kind": "request_status", **data})
        except Exception:
            pass

    async def tick_once(self, elapsed_sec: int = 5) -> EnforcementState:
        tamper = self.time_engine.check_local_clock_tamper()
        if tamper:
            self.sync.enqueue_system_event("clock_tamper", {"reason": tamper.reason, "delta_sec": tamper.delta_sec})

        state = self.enforcer.evaluate()
        self._last_state = state

        billable = self.counter.tick(
            elapsed_sec,
            session_locked=(state.mode == "LOCKED" or self._session_locked),
            idle_sec=self._idle_sec,
            media_active=self._media_active,
            fullscreen=self._fullscreen,
            paused=(state.mode == "PAUSED"),
        )
        ldate = self.time_engine.trusted_local_date()
        if billable != 0:
            self.db.add_usage(ldate, "TOTAL", billable)
            if billable > 0:
                self.sync.enqueue_usage_event("app_stop", "active-session", billable)

        # Enforce NetFilter mode
        self.netfilter.apply_policy(self.enforcer.policy)
        self.netfilter.set_mode("LOCKED" if state.mode == "LOCKED" else "NORMAL", paused=(state.mode == "PAUSED"))

        # Enforce running apps
        if state.mode != "PAUSED":
            for blk in self.app_controller.scan_and_enforce(self.enforcer.policy, terminate=True):
                self.sync.enqueue_usage_event("blocked_app", blk["subject"], 0)
                await self.ipc.broadcast(
                    {
                        "kind": "blocked",
                        "subject": blk["subject"],
                        "target_type": "APP",
                        "rule_name": blk["rule_name"],
                        "actor": blk["actor"],
                        "reason": blk["reason"],
                    }
                )

        # Broadcast current state to Tray
        await self.ipc.broadcast(
            {
                "kind": "state",
                "mode": state.mode,
                "remaining_sec": state.remaining_sec,
                "bucket_remaining": state.bucket_remaining,
                "reason": state.reason,
                "nt6_urls": self.enforcer.policy.nt6_exempt_domains,
                "emergency_numbers": ["111", "113", "114", "115"],
            }
        )
        if state.warning_level is not None:
            await self.ipc.broadcast({"kind": "warn", "minutes_left": state.warning_level})
        return state

    async def run(self, stop_event: asyncio.Event) -> None:
        dns_backup = self.data_dir / "dns_backup.json"
        await self.netfilter.start()
        await self.ipc.start_tcp_ipc(port=self.ipc_port)

        if self.manage_system_network:
            snapshot_dns_interfaces(dns_backup)
            apply_local_dns_all_interfaces()
            if self.enforcer.policy.doh_guard_enabled:
                apply_browser_doh_policies()
                apply_firewall_dot_doh_rules()

        ws_task = asyncio.create_task(self.sync.ws_listen_loop(stop_event))
        hb_counter = 0
        try:
            while not stop_event.is_set():
                await self.tick_once(elapsed_sec=5)
                hb_counter += 5
                if hb_counter >= 30:
                    hb_counter = 0
                    ldate = self.time_engine.trusted_local_date()
                    used = self.db.get_usage(ldate, "TOTAL")["used_sec"]
                    await self.sync.heartbeat(self._last_state.mode, used)
                    await self.sync.flush_outbox()
                    if self.manage_system_network:
                        tampered = verify_interface_dns_locked()
                        if tampered:
                            apply_local_dns_all_interfaces()
                            self.sync.enqueue_system_event("dns_changed", {"adapters": tampered})
                try:
                    await asyncio.wait_for(stop_event.wait(), timeout=5.0)
                except asyncio.TimeoutError:
                    continue
        finally:
            ws_task.cancel()
            await self.ipc.stop()
            await self.netfilter.stop()
            if self.manage_system_network:
                restore_dns_interfaces(dns_backup)
            self.db.close()
