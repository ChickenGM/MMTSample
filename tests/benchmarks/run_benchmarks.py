"""Real software benchmarks for M4 (>= 30 samples), M5 (3 fault scenarios), M6 (clock skew), and M1 logs."""

from __future__ import annotations

import asyncio
import json
import os
import socket
import statistics
import tempfile
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

import httpx
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import psutil
from dnslib import A, DNSRecord, QTYPE, RCODE, RR

from agent.netfilter.dns_proxy import LocalDNSProxy
from agent.service.app_controller import AppController
from agent.service.local_db import AgentLocalDB
from agent.service.state_machine import PolicyEnforcer
from agent.service.sync_client import SyncClient
from agent.service.time_engine import TimeEngine
from common.crypto.ed25519 import generate_ed25519_keypair
from server.app.config import Settings
from server.app.main import create_app


def percentile(sorted_vals: list[float], pct: float) -> float:
    if not sorted_vals:
        return 0.0
    idx = (len(sorted_vals) - 1) * pct
    lo = int(idx)
    hi = min(len(sorted_vals) - 1, lo + 1)
    frac = idx - lo
    return sorted_vals[lo] * (1 - frac) + sorted_vals[hi] * frac


def _start_mock_upstream_udp() -> tuple[socket.socket, int]:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    return sock, port


async def benchmark_m4_dns_latency(samples: int = 40) -> dict:
    """Measure real UDP DNS resolution latency with & without proxy (cold & warm cache)."""
    import threading

    up_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    up_sock.bind(("127.0.0.1", 0))
    up_sock.settimeout(0.2)
    up_port = up_sock.getsockname()[1]
    stop_up = threading.Event()

    def _up_worker() -> None:
        while not stop_up.is_set():
            try:
                data, addr = up_sock.recvfrom(4096)
            except socket.timeout:
                continue
            except OSError:
                break
            req = DNSRecord.parse(data)
            rep = req.reply()
            rep.add_answer(RR(req.q.qname, QTYPE.A, rdata=A("93.184.216.34"), ttl=60))
            up_sock.sendto(rep.pack(), addr)

    up_thread = threading.Thread(target=_up_worker, daemon=True)
    up_thread.start()

    proxy = LocalDNSProxy(listen_host="127.0.0.1", listen_port=0, upstream_host="127.0.0.1", upstream_port=up_port)
    proxy_port = await proxy.start()

    def _udp_query(host: str, port: int, domain: str) -> tuple[float, str]:
        pkt = DNSRecord.question(domain, "A").pack()
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as c:
            c.settimeout(2.0)
            t0 = time.perf_counter()
            c.sendto(pkt, (host, port))
            raw, _ = c.recvfrom(4096)
            dt_ms = (time.perf_counter() - t0) * 1000.0
            rec = DNSRecord.parse(raw)
            return dt_ms, RCODE[rec.header.rcode]

    # Warmup
    await asyncio.to_thread(_udp_query, "127.0.0.1", up_port, "warmup.example.com")
    await asyncio.to_thread(_udp_query, "127.0.0.1", proxy_port, "warmup.example.com")

    direct_lat = []
    cold_lat = []
    warm_lat = []
    m1_logs = []

    for i in range(samples):
        d_ms, _ = await asyncio.to_thread(_udp_query, "127.0.0.1", up_port, f"direct-{i}.example.com")
        direct_lat.append(d_ms)

        c_ms, rc_c = await asyncio.to_thread(_udp_query, "127.0.0.1", proxy_port, f"cold-{i}.example.com")
        cold_lat.append(c_ms)

        w_ms, rc_w = await asyncio.to_thread(_udp_query, "127.0.0.1", proxy_port, "warm-cached.example.com")
        warm_lat.append(w_ms)

        if i == 0:
            b_ms, rc_b = await asyncio.to_thread(_udp_query, "127.0.0.1", proxy_port, "tiktok.com")
            m1_logs.append({"query": "tiktok.com A", "rcode": rc_b, "latency_ms": round(b_ms, 3)})
            m1_logs.append({"query": "cold-0.example.com A", "rcode": rc_c, "latency_ms": round(c_ms, 3)})
            m1_logs.append({"query": "warm-cached.example.com A", "rcode": rc_w, "latency_ms": round(w_ms, 3)})

    await proxy.stop()
    stop_up.set()
    up_sock.close()
    up_thread.join(timeout=1.0)

    def _stats(arr: list[float]) -> dict:
        s = sorted(arr)
        return {
            "samples": len(s),
            "p50_ms": round(percentile(s, 0.50), 3),
            "p95_ms": round(percentile(s, 0.95), 3),
            "mean_ms": round(statistics.mean(s), 3),
        }

    return {
        "direct_upstream": _stats(direct_lat),
        "proxy_cold_cache": _stats(cold_lat),
        "proxy_warm_cache": _stats(warm_lat),
        "m1_wire_logs": m1_logs,
    }


def benchmark_m4_cpu_ram(samples: int = 30) -> dict:
    """Measure real process CPU and RSS RAM at idle and during peak SHA-256 + psutil scan."""
    proc = psutil.Process(os.getpid())
    ctrl = AppController()

    idle_ram = []
    idle_cpu = []
    proc.cpu_percent(interval=None)
    for _ in range(samples):
        time.sleep(0.02)
        idle_cpu.append(proc.cpu_percent(interval=None))
        idle_ram.append(proc.memory_info().rss / (1024 * 1024))

    # Peak load: scanning & SHA-256 hashing a synthetic 2 MB executable + psutil process list
    with tempfile.TemporaryDirectory() as td:
        bin_file = Path(td) / "peak_sample.exe"
        bin_file.write_bytes(b"MZ" + os.urandom(2 * 1024 * 1024))
        peak_ram = []
        peak_cpu = []
        proc.cpu_percent(interval=None)
        for i in range(samples):
            ctrl._hash_cache.clear()  # force uncached SHA-256 computation
            ctrl.identify_path(str(bin_file), "peak_sample.exe", pid=1000 + i)
            _ = list(psutil.process_iter(["pid", "name"]))[:15]
            peak_cpu.append(proc.cpu_percent(interval=None))
            peak_ram.append(proc.memory_info().rss / (1024 * 1024))

    return {
        "samples": samples,
        "idle": {
            "cpu_mean_pct": round(statistics.mean(idle_cpu), 2),
            "ram_mean_mb": round(statistics.mean(idle_ram), 2),
            "ram_max_mb": round(max(idle_ram), 2),
        },
        "peak_scan_hash": {
            "cpu_mean_pct": round(statistics.mean(peak_cpu), 2),
            "ram_mean_mb": round(statistics.mean(peak_ram), 2),
            "ram_max_mb": round(max(peak_ram), 2),
        },
    }


async def benchmark_m4_policy_and_m5_fault(samples: int = 30) -> dict:
    """Measure policy application latency (>=30 samples), urgent command latency, and M5 fault recovery."""
    from fastapi.testclient import TestClient

    class _ASGITransport(httpx.AsyncBaseTransport):
        def __init__(self, asgi_app):
            self._t = httpx.ASGITransport(app=asgi_app)

        async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
            return await self._t.handle_async_request(request)

    with tempfile.TemporaryDirectory() as td:
        td_path = Path(td)
        priv, pub = generate_ed25519_keypair()
        cfg = Settings(
            database_url=f"sqlite:///{(td_path / 'bench.db').as_posix()}",
            enc_key="bench-key-32bytes",
            jwt_secret="bench-jwt-secret-32bytes-minimum",
            ed25519_priv_b64=priv,
            ed25519_pub_b64=pub,
            enable_scheduler=False,
        )
        app = create_app(settings=cfg, seed_on_startup=True)
        with TestClient(app) as client:
            csrf = client.post(
                "/api/v1/auth/login",
                json={"email": "parent@demo.local", "password": "OpenGuard2026!"},
            ).json()["csrf_token"]
            cid = client.get("/api/v1/children").json()["items"][0]["child_id"]
            code = client.post(
                "/api/v1/devices/enroll-code",
                headers={"X-CSRF-Token": csrf},
                json={"child_id": cid, "guardian_consent_accepted": True},
            ).json()["code"]

            adb = AgentLocalDB(td_path / "agent.db")
            te = TimeEngine(adb)
            enf = PolicyEnforcer(adb, te)
            sync = SyncClient("http://testserver", adb, te, enf, transport=_ASGITransport(app))
            await sync.enroll(code, "fp-bench-001", "Bench-PC")

            # M4: Policy apply latency (PUT policy -> agent fetch + verify + cache)
            pol_latencies = []
            for i in range(samples):
                r_get = client.get(f"/api/v1/children/{cid}/policy")
                body = r_get.json()["body"]
                body["weekday_quota_min"] = 60 + (i % 30)
                t0 = time.perf_counter()
                r_put = client.put(
                    f"/api/v1/children/{cid}/policy",
                    headers={"X-CSRF-Token": csrf, "If-Match": r_get.headers["ETag"]},
                    json={"body": body, "change_summary": f"Bench {i}"},
                )
                assert r_put.status_code == 200
                await sync.heartbeat("ACTIVE", 0)
                pol_latencies.append((time.perf_counter() - t0) * 1000.0)

            # M4: Urgent WS command latency (30 samples)
            cmd_latencies = []
            dev_id = adb.get_secret("device_id")
            tok = adb.get_secret("access_token")
            with client.websocket_connect(f"/ws/device?token={tok}") as ws:
                for _ in range(samples):
                    t0 = time.perf_counter()
                    client.post(
                        f"/api/v1/devices/{dev_id}/commands",
                        headers={"X-CSRF-Token": csrf},
                        json={"type": "LOCK", "reason": "Bench"},
                    )
                    msg = ws.receive_json()
                    await sync.handle_command(msg)
                    cmd_latencies.append((time.perf_counter() - t0) * 1000.0)

            # M5: Fault scenarios (5 runs each)
            m5_offline_sync_ms = []
            for k in range(5):
                sync.enqueue_usage_event("app_stop", "Scratch", 30)
                t0 = time.perf_counter()
                await sync.flush_outbox()
                m5_offline_sync_ms.append((time.perf_counter() - t0) * 1000.0)

            m5_agent_reload_ms = []
            adb.close()
            for _ in range(5):
                t0 = time.perf_counter()
                adb2 = AgentLocalDB(td_path / "agent.db")
                te2 = TimeEngine(adb2)
                enf2 = PolicyEnforcer(adb2, te2, server_pub_b64=pub)
                assert enf2.version >= 1
                m5_agent_reload_ms.append((time.perf_counter() - t0) * 1000.0)
                adb2.close()

        # Server restart recovery (5 runs)
        m5_server_restart_ms = []
        for _ in range(5):
            t0 = time.perf_counter()
            app2 = create_app(settings=cfg, seed_on_startup=False)
            with TestClient(app2) as c2:
                assert c2.get("/health").status_code == 200
            m5_server_restart_ms.append((time.perf_counter() - t0) * 1000.0)

    ps = sorted(pol_latencies)
    cs = sorted(cmd_latencies)
    return {
        "m4_policy_apply": {
            "samples": len(ps),
            "p50_ms": round(percentile(ps, 0.50), 2),
            "p95_ms": round(percentile(ps, 0.95), 2),
            "max_ms": round(max(ps), 2),
        },
        "m4_ws_command": {
            "samples": len(cs),
            "p50_ms": round(percentile(cs, 0.50), 2),
            "p95_ms": round(percentile(cs, 0.95), 2),
            "max_ms": round(max(cs), 2),
        },
        "m5_fault_recovery": {
            "offline_batch_sync_mean_ms": round(statistics.mean(m5_offline_sync_ms), 2),
            "agent_cache_reload_mean_ms": round(statistics.mean(m5_agent_reload_ms), 2),
            "server_restart_mean_ms": round(statistics.mean(m5_server_restart_ms), 2),
        },
    }


def benchmark_m6_clock() -> dict:
    with tempfile.TemporaryDirectory() as td:
        db = AgentLocalDB(Path(td) / "clock.db")
        base = datetime(2026, 11, 24, 9, 0, tzinfo=timezone.utc)
        state = {"mono": 100.0, "sys": base}
        te = TimeEngine(db, mono_fn=lambda: state["mono"], sys_utc_fn=lambda: state["sys"])
        orig_date = te.trusted_local_date()

        state["sys"] = base - timedelta(hours=3)
        back = te.check_local_clock_tamper()

        state["sys"] = base + timedelta(hours=24)
        fwd = te.check_local_clock_tamper()

        db.close()
        return {
            "original_local_date": orig_date,
            "backward_3h_detected": back.reason if back else None,
            "backward_3h_delta_sec": back.delta_sec if back else 0,
            "forward_24h_detected": fwd.reason if fwd else None,
            "trusted_date_after_tamper": te.trusted_local_date(),
        }


def generate_charts(res: dict, out_dir: Path) -> None:
    dns = res["m4_dns"]
    labels = ["Direct Upstream", "Proxy Cold Cache", "Proxy Warm Cache"]
    p50s = [dns["direct_upstream"]["p50_ms"], dns["proxy_cold_cache"]["p50_ms"], dns["proxy_warm_cache"]["p50_ms"]]
    p95s = [dns["direct_upstream"]["p95_ms"], dns["proxy_cold_cache"]["p95_ms"], dns["proxy_warm_cache"]["p95_ms"]]

    fig, ax = plt.subplots(figsize=(6.4, 3.3))
    x = [0, 1, 2]
    ax.bar([i - 0.18 for i in x], p50s, width=0.35, label="p50 (ms)", color="#2563eb")
    ax.bar([i + 0.18 for i in x], p95s, width=0.35, label="p95 (ms)", color="#f59e0b")
    ax.set_xticks(x)
    ax.set_xticklabels(labels)
    ax.set_ylabel("Latency (ms)")
    ax.set_title("M4: Do tre phan giai DNS (40 mau/nhom)")
    ax.legend()
    plt.tight_layout()
    fig.savefig(out_dir / "m4_dns_latency.png", dpi=150)
    plt.close(fig)

    pol_ws = res["m4_policy_ws"]
    fig, ax = plt.subplots(figsize=(6.0, 3.0))
    ax.bar(
        ["Policy Apply\n(p95 ms)", "WS Command\n(p95 ms)"],
        [pol_ws["m4_policy_apply"]["p95_ms"], pol_ws["m4_ws_command"]["p95_ms"]],
        color=["#12355b", "#15803d"],
    )
    ax.set_ylabel("Latency (ms)")
    ax.set_title("M4: Do tre ap dung chinh sach & lenh khan (30 mau)")
    plt.tight_layout()
    fig.savefig(out_dir / "m4_policy_ws_latency.png", dpi=150)
    plt.close(fig)


async def main() -> None:
    out_dir = Path(__file__).resolve().parent
    dns_res = await benchmark_m4_dns_latency(40)
    cpu_ram_res = benchmark_m4_cpu_ram(30)
    pol_m5_res = await benchmark_m4_policy_and_m5_fault(30)
    m6_res = benchmark_m6_clock()

    from tests.benchmarks.dns_eval import evaluate_dns_dataset

    eval_res = evaluate_dns_dataset()

    combined = {
        "dns_eval": eval_res,
        "m4_dns": dns_res,
        "m4_cpu_ram": cpu_ram_res,
        "m4_policy_ws": pol_m5_res,
        "m6_clock": m6_res,
    }
    (out_dir / "results.json").write_text(json.dumps(combined, ensure_ascii=False, indent=2), encoding="utf-8")
    generate_charts(combined, out_dir)
    print("BENCHMARK DONE")


if __name__ == "__main__":
    asyncio.run(main())
