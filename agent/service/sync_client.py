"""Sync Client: HTTPS pinned API client, 30s heartbeat, WebSocket urgent commands, offline outbox."""

from __future__ import annotations

import asyncio
import json
import ssl
import time
import uuid
from datetime import datetime, timezone
from typing import Any, Callable

import httpx
import websockets

from agent.service.local_db import AgentLocalDB
from agent.service.state_machine import PolicyEnforcer
from agent.service.time_engine import TimeEngine
from common.crypto.tls import verify_pinned_spki


class SyncClient:
    """Handles server enrollment, token refresh, heartbeat, WebSocket push, and batched outbox."""

    def __init__(
        self,
        base_url: str,
        local_db: AgentLocalDB,
        time_engine: TimeEngine,
        enforcer: PolicyEnforcer,
        ca_cert_path: str | None = None,
        pinned_spkis: list[str] | None = None,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.db = local_db
        self.time_engine = time_engine
        self.enforcer = enforcer
        self.ca_cert_path = ca_cert_path
        self.pinned_spkis = pinned_spkis or []
        self._transport = transport
        self._on_command_cb: Callable[[dict[str, Any]], None] | None = None

    def _make_client(self) -> httpx.AsyncClient:
        verify: bool | str = self.ca_cert_path if self.ca_cert_path else True
        if self.base_url.startswith("http://"):
            verify = False
        return httpx.AsyncClient(
            base_url=self.base_url,
            verify=verify,
            timeout=10.0,
            transport=self._transport,
        )

    def verify_tls_certificate_der(self, cert_der: bytes) -> bool:
        """Verify server certificate SPKI against pinned set (F5)."""
        return verify_pinned_spki(cert_der, self.pinned_spkis)

    def _auth_headers(self) -> dict[str, str]:
        tok = self.db.get_secret("access_token") or ""
        return {"Authorization": f"Bearer {tok}"} if tok else {}

    async def enroll(self, code: str, fingerprint: str, device_name: str = "Windows PC") -> dict[str, Any]:
        async with self._make_client() as client:
            resp = await client.post(
                "/api/v1/enroll",
                json={
                    "code": code,
                    "device_fingerprint": fingerprint,
                    "device_name": device_name,
                    "agent_version": "1.0.0",
                },
            )
            resp.raise_for_status()
            data = resp.json()
            self.db.set_secret("device_id", data["device_id"])
            self.db.set_secret("child_id", data["child_id"])
            self.db.set_secret("access_token", data["access_token"])
            self.db.set_secret("refresh_token", data["refresh_token"])
            self.db.set_secret("server_ed25519_pub", data["server_ed25519_pub"])
            self.enforcer.server_pub_b64 = data["server_ed25519_pub"]
            return data

    async def refresh_tokens(self) -> bool:
        refresh = self.db.get_secret("refresh_token")
        if not refresh:
            return False
        async with self._make_client() as client:
            resp = await client.post("/api/v1/agent/token/refresh", json={"refresh_token": refresh})
            if resp.status_code != 200:
                return False
            data = resp.json()
            self.db.set_secret("access_token", data["access_token"])
            self.db.set_secret("refresh_token", data["refresh_token"])
            return True

    async def _authed_request(self, method: str, url: str, **kwargs) -> httpx.Response:
        async with self._make_client() as client:
            resp = await client.request(method, url, headers=self._auth_headers(), **kwargs)
            if resp.status_code == 401 and await self.refresh_tokens():
                resp = await client.request(method, url, headers=self._auth_headers(), **kwargs)
            return resp

    async def fetch_and_apply_policy(self) -> tuple[bool, str]:
        resp = await self._authed_request("GET", "/api/v1/agent/policy")
        if resp.status_code != 200:
            return False, f"http_{resp.status_code}"
        env = resp.json()
        ok, reason = self.enforcer.apply_signed_policy(env)
        if not ok:
            self.enqueue_system_event("policy_rejected", {"reason": reason, "version": env.get("version")})
        return ok, reason

    async def heartbeat(self, mode: str, used_today_sec: int) -> dict[str, Any] | None:
        resp = await self._authed_request(
            "POST",
            "/api/v1/agent/heartbeat",
            json={
                "policy_version": self.enforcer.version,
                "used_today_sec": used_today_sec,
                "mode": mode,
                "device_utc": datetime.now(timezone.utc).isoformat(),
            },
        )
        if resp.status_code != 200:
            return None
        data = resp.json()
        srv_utc = datetime.fromisoformat(data["server_utc"].replace("Z", "+00:00"))
        tamper = self.time_engine.reconcile_with_server(srv_utc)
        if tamper:
            self.enqueue_system_event(
                "clock_tamper",
                {"reason": tamper.reason, "delta_sec": tamper.delta_sec, "observed": tamper.observed_sys_utc},
            )
        ldate = self.time_engine.trusted_local_date()
        self.db.set_lease(ldate, "TOTAL", int(data.get("quota_lease_sec", 0)))

        if data.get("policy_outdated"):
            await self.fetch_and_apply_policy()

        for cmd in data.get("pending_commands", []):
            await self.handle_command(cmd)
        return data

    async def handle_command(self, cmd: dict[str, Any]) -> str:
        cid = cmd.get("command_id", "")
        if not cid:
            return "INVALID"
        if self.db.has_seen_command(cid):
            return "ALREADY_APPLIED"
        exp = datetime.fromisoformat(str(cmd["expires_at"]).replace("Z", "+00:00"))
        if exp <= self.time_engine.trusted_utc():
            status = "REJECTED_EXPIRED"
        else:
            ctype = cmd.get("type")
            payload = cmd.get("payload") or {}
            if ctype == "LOCK":
                self.enforcer.set_manual_lock(True, payload.get("reason", "Phụ huynh khóa máy"))
            elif ctype == "UNLOCK":
                self.enforcer.set_manual_lock(False)
            elif ctype == "ADD_TIME":
                self.enforcer.add_time_override(int(payload.get("minutes", 15)))
            elif ctype == "PAUSE":
                self.enforcer.set_pause(int(payload.get("minutes", 120)))
                self.enqueue_system_event("pause_on", {"minutes": int(payload.get("minutes", 120))})
            elif ctype == "POLICY_CHANGED":
                await self.fetch_and_apply_policy()
            elif ctype == "DELETE_DATA":
                self.db.apply_tombstone(payload.get("deleted_before", self.time_engine.trusted_utc().isoformat()))
            status = "APPLIED"

        self.db.mark_command_seen(cid, self.time_engine.trusted_utc().isoformat())
        await self._authed_request(
            "POST",
            f"/api/v1/agent/commands/{cid}/ack",
            json={"type": "ACK", "command_id": cid, "applied_at": self.time_engine.trusted_utc().isoformat(), "status": status},
        )
        if self._on_command_cb:
            self._on_command_cb(cmd)
        return status

    def enqueue_usage_event(self, ev_type: str, subject: str, duration_sec: int = 0) -> str:
        dev_id = self.db.get_secret("device_id") or "local-dev"
        child_id = self.db.get_secret("child_id") or "local-child"
        ev_id = str(uuid.uuid4())
        ts = self.time_engine.trusted_utc().isoformat()
        tomb = self.db.get_tombstone()
        if tomb and ts <= tomb:
            return ev_id
        self.db.enqueue_event(
            ev_id,
            "usage",
            {
                "event_id": ev_id,
                "ts": ts,
                "device_id": dev_id,
                "child_id": child_id,
                "type": ev_type,
                "subject": subject[:255],
                "duration_sec": max(0, duration_sec),
                "policy_id": self.enforcer.policy_id,
            },
            ts,
        )
        return ev_id

    def enqueue_system_event(self, sys_type: str, detail: dict[str, Any]) -> str:
        dev_id = self.db.get_secret("device_id") or "local-dev"
        sid = str(uuid.uuid4())
        ts = self.time_engine.trusted_utc().isoformat()
        self.db.enqueue_event(
            sid,
            "system",
            {"sys_event_id": sid, "device_id": dev_id, "type": sys_type, "ts": ts, "detail": detail},
            ts,
        )
        return sid

    async def flush_outbox(self) -> dict[str, Any]:
        now_m = time.monotonic()
        items = self.db.pending_outbox(limit=200, now_mono=now_m)
        if not items:
            return {"sent": 0}
        usage = [i["payload"] for i in items if i["kind"] == "usage"]
        system = [i["payload"] for i in items if i["kind"] == "system"]
        resp = await self._authed_request(
            "POST",
            "/api/v1/agent/events:batch",
            json={"usage_events": usage, "system_events": system},
        )
        if resp.status_code == 200:
            self.db.mark_outbox_sent([i["event_id"] for i in items], self.time_engine.trusted_utc().isoformat())
            return resp.json()
        for it in items:
            delay = min(300, 2 ** min(8, it["attempts"] + 1))
            self.db.mark_outbox_retry(it["event_id"], now_m + delay)
        return {"sent": 0, "error": resp.status_code}

    async def ws_listen_loop(self, stop_event: asyncio.Event) -> None:
        backoff = 1.0
        ws_base = self.base_url.replace("https://", "wss://").replace("http://", "ws://")
        while not stop_event.is_set():
            tok = self.db.get_secret("access_token") or ""
            if not tok:
                await asyncio.sleep(2.0)
                continue
            ssl_ctx = None
            if ws_base.startswith("wss://"):
                ssl_ctx = ssl.create_default_context(cafile=self.ca_cert_path)
                ssl_ctx.minimum_version = ssl.TLSVersion.TLSv1_2
            try:
                async with websockets.connect(f"{ws_base}/ws/device?token={tok}", ssl=ssl_ctx) as ws:
                    backoff = 1.0
                    while not stop_event.is_set():
                        raw = await asyncio.wait_for(ws.recv(), timeout=25.0)
                        msg = json.loads(raw)
                        if msg.get("command_id"):
                            st = await self.handle_command(msg)
                            await ws.send(
                                json.dumps(
                                    {
                                        "type": "ACK",
                                        "command_id": msg["command_id"],
                                        "applied_at": self.time_engine.trusted_utc().isoformat(),
                                        "status": st,
                                    }
                                )
                            )
            except asyncio.TimeoutError:
                continue
            except Exception:
                await asyncio.sleep(backoff)
                backoff = min(30.0, backoff * 2)
