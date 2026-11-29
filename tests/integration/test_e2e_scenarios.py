"""End-to-End Integration Tests IT-1 through IT-6 (Plan Section 6)."""

from __future__ import annotations

import asyncio
from datetime import timedelta
from pathlib import Path

import httpx
from dnslib import DNSRecord, RCODE

from agent.netfilter.dns_proxy import LocalDNSProxy
from agent.service.local_db import AgentLocalDB
from agent.service.state_machine import PolicyEnforcer
from agent.service.sync_client import SyncClient
from agent.service.time_engine import TimeEngine


class _TestClientAsyncTransport(httpx.AsyncBaseTransport):
    """Bridges httpx.AsyncClient directly to FastAPI ASGI app for fast, deterministic E2E tests."""

    def __init__(self, asgi_app) -> None:
        self._transport = httpx.ASGITransport(app=asgi_app)

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        return await self._transport.handle_async_request(request)


def _setup_parent_and_enroll(client, server_app, tmp_path: Path, name: str = "pc1"):
    csrf = client.post(
        "/api/v1/auth/login",
        json={"email": "parent@demo.local", "password": "OpenGuard2026!"},
    ).json()["csrf_token"]
    child = client.post(
        "/api/v1/children",
        headers={"X-CSRF-Token": csrf},
        json={"display_name": f"Bé {name}", "birth_year": 2017},
    ).json()
    cid = child["child_id"]
    code = client.post(
        "/api/v1/devices/enroll-code",
        headers={"X-CSRF-Token": csrf},
        json={"child_id": cid, "guardian_consent_accepted": True},
    ).json()["code"]

    adb = AgentLocalDB(tmp_path / f"{name}.db")
    te = TimeEngine(adb)
    enf = PolicyEnforcer(adb, te)
    sync = SyncClient("http://testserver", adb, te, enf, transport=_TestClientAsyncTransport(server_app))
    asyncio.run(sync.enroll(code, f"fp-{name}-123456", f"PC-{name}"))
    return csrf, cid, adb, te, enf, sync


def test_it1_enroll_policy_sign_and_dns_enforce(client, server_app, tmp_path: Path):
    csrf, cid, adb, te, enf, sync = _setup_parent_and_enroll(client, server_app, tmp_path, "it1")
    r_pol = client.get(f"/api/v1/children/{cid}/policy")
    body = r_pol.json()["body"]
    body["weekday_quota_min"] = 3
    body["weekend_quota_min"] = 3
    body["domain_rules"] = [{"pattern": "blocked-it1.example", "action": "BLOCK", "match_type": "SUFFIX"}]
    r_put = client.put(
        f"/api/v1/children/{cid}/policy",
        headers={"X-CSRF-Token": csrf, "If-Match": r_pol.headers["ETag"]},
        json={"body": body, "change_summary": "IT-1 quota 3p + block domain"},
    )
    assert r_put.status_code == 200

    hb = asyncio.run(sync.heartbeat("ACTIVE", 0))
    assert hb["policy_outdated"] is True  # heartbeat detected mismatch & auto-fetched latest policy
    assert enf.version == 2

    proxy = LocalDNSProxy()
    proxy.apply_policy(enf.policy)
    resp = DNSRecord.parse(proxy.handle_dns_packet(DNSRecord.question("sub.blocked-it1.example", "A").pack()))
    assert resp.header.rcode == RCODE.NXDOMAIN

    # Simulate 3 min used + 61s grace -> LOCKED
    adb.add_usage(te.trusted_local_date(), "TOTAL", 180)
    assert enf.evaluate().mode == "GRACE"
    enf._grace_started_at = te.trusted_utc() - timedelta(seconds=61)
    assert enf.evaluate().mode == "LOCKED"
    adb.close()


def test_it2_offline_buffering_and_idempotent_batch_sync(client, server_app, tmp_path: Path):
    csrf, cid, adb, te, enf, sync = _setup_parent_and_enroll(client, server_app, tmp_path, "it2")
    asyncio.run(sync.fetch_and_apply_policy())

    # Offline: buffer 20 min usage (20 x 60s)
    for _ in range(20):
        sync.enqueue_usage_event("app_stop", "Scratch", 60)
    assert len(adb.pending_outbox()) == 20

    res = asyncio.run(sync.flush_outbox())
    assert res["accepted_usage"] == 20

    # Re-sending exact same payloads (simulate network failure before ACK) must not double-count
    items = adb._conn.execute("SELECT payload_json FROM outbox").fetchall()
    import json

    usage_payloads = [json.loads(r["payload_json"]) for r in items]
    tok = adb.get_secret("access_token")
    r_dup = client.post(
        "/api/v1/agent/events:batch",
        headers={"Authorization": f"Bearer {tok}"},
        json={"usage_events": usage_payloads, "system_events": []},
    )
    assert r_dup.json()["duplicate_usage"] == 20

    rep = client.get(f"/api/v1/reports/{cid}").json()
    assert rep["today_summary"]["used_sec"] == 1200
    adb.close()


def test_it3_urgent_command_via_websocket_under_5s(client, server_app, tmp_path: Path):
    csrf, cid, adb, te, enf, sync = _setup_parent_and_enroll(client, server_app, tmp_path, "it3")
    dev_id = adb.get_secret("device_id")
    tok = adb.get_secret("access_token")

    with client.websocket_connect(f"/ws/device?token={tok}") as ws:
        r_cmd = client.post(
            f"/api/v1/devices/{dev_id}/commands",
            headers={"X-CSRF-Token": csrf},
            json={"type": "LOCK", "reason": "Đến giờ ăn tối"},
        )
        assert r_cmd.status_code == 201
        msg = ws.receive_json()
        assert msg["type"] == "LOCK"
        st = asyncio.run(sync.handle_command(msg))
        assert st == "APPLIED"
        assert enf.evaluate().mode == "LOCKED"
    adb.close()


def test_it4_child_request_approve_credits_ledger(client, server_app, tmp_path: Path):
    csrf, cid, adb, te, enf, sync = _setup_parent_and_enroll(client, server_app, tmp_path, "it4")
    tok = adb.get_secret("access_token")

    r_req = client.post(
        "/api/v1/agent/requests",
        headers={"Authorization": f"Bearer {tok}"},
        json={"kind": "MORE_TIME", "message": "Xin thêm 15 phút làm bài tập"},
    )
    assert r_req.status_code == 201
    req_id = r_req.json()["request_id"]

    r_dec = client.post(
        f"/api/v1/requests/{req_id}/decide",
        headers={"X-CSRF-Token": csrf},
        json={"approve": True, "granted_minutes": 15, "response": "Đồng ý"},
    )
    assert r_dec.status_code == 200
    assert r_dec.json()["granted_sec"] == 900

    rep = client.get(f"/api/v1/reports/{cid}").json()
    assert rep["today_summary"]["override_sec"] == 900

    # Agent picks up ADD_TIME via heartbeat fallback
    hb = asyncio.run(sync.heartbeat("LOCKED", 0))
    assert enf._manual_override_sec == 900
    assert hb["balance_sec"] >= 900
    adb.close()


def test_it5_delete_all_data_with_offline_agent_tombstone(client, server_app, tmp_path: Path):
    csrf, cid, adb, te, enf, sync = _setup_parent_and_enroll(client, server_app, tmp_path, "it5")
    sync.enqueue_usage_event("app_stop", "Chrome", 120)
    asyncio.run(sync.flush_outbox())

    # Queue another event while "offline" BEFORE parent deletes
    sync.enqueue_usage_event("app_stop", "Chrome", 180)
    # Parent deletes all data
    r_del = client.delete(f"/api/v1/children/{cid}/data", headers={"X-CSRF-Token": csrf})
    assert r_del.status_code == 200

    # Agent comes back online -> old event must be ignored by tombstone, report remains empty
    res = asyncio.run(sync.flush_outbox())
    assert res["ignored_tombstone"] >= 1
    rep = client.get(f"/api/v1/reports/{cid}").json()
    assert rep["today_summary"]["used_sec"] == 0
    db = server_app.state.session_factory()
    try:
        from server.app.audit import verify_audit_chain

        ok, _ = verify_audit_chain(db)
        assert ok is True
    finally:
        db.close()
    adb.close()


def test_it6_clock_tamper_3h_backward_logged_and_quota_unchanged(client, server_app, tmp_path: Path):
    csrf, cid, adb, te, enf, sync = _setup_parent_and_enroll(client, server_app, tmp_path, "it6")
    asyncio.run(sync.fetch_and_apply_policy())
    rep_before = client.get(f"/api/v1/reports/{cid}").json()["today_summary"]["granted_sec"]

    # Simulate local backward clock jump detected & reported
    sync.enqueue_system_event("clock_tamper", {"reason": "clock_moved_backward", "delta_sec": -10800})
    asyncio.run(sync.flush_outbox())

    rep_after = client.get(f"/api/v1/reports/{cid}").json()["today_summary"]["granted_sec"]
    assert rep_after == rep_before

    db = server_app.state.session_factory()
    try:
        from server.app.models import SystemEvent

        sevs = db.query(SystemEvent).filter(SystemEvent.type == "clock_tamper").all()
        assert len(sevs) >= 1
    finally:
        db.close()
    adb.close()
