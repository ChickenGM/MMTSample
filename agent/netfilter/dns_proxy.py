"""Local UDP + TCP DNS Proxy implementing Contract C5 (F2, M1-M3)."""

from __future__ import annotations

import asyncio
import ctypes
import socket
import struct
import sys
import time
from typing import Callable

from dnslib import A, AAAA, CNAME, DNSHeader, DNSRecord, QTYPE, RCODE, RR

from agent.netfilter.categories import CategoryDatabase
from agent.netfilter.matcher import MatchDecision, evaluate_domain_policy, normalize_domain, registrable_domain
from agent.netfilter.safesearch import safesearch_override
from common.contracts.schemas import PolicyBody


def flush_windows_dns_cache() -> bool:
    """Flush Windows DNS stub resolver cache (dnsapi.DnsFlushResolverCache)."""
    if sys.platform != "win32":
        return False
    try:
        dnsapi = ctypes.windll.dnsapi
        res = dnsapi.DnsFlushResolverCache()
        return bool(res)
    except Exception:
        return False


class LocalDNSProxy:
    """Asyncio UDP + TCP DNS proxy at 127.0.0.1:53 (configurable port for non-admin tests)."""

    def __init__(
        self,
        listen_host: str = "127.0.0.1",
        listen_port: int = 53,
        upstream_host: str = "8.8.8.8",
        upstream_port: int = 53,
        categories: CategoryDatabase | None = None,
        mock_upstream: Callable[[DNSRecord], bytes] | None = None,
    ) -> None:
        self.listen_host = listen_host
        self.listen_port = listen_port
        self.upstream_host = upstream_host
        self.upstream_port = upstream_port
        self.categories = categories or CategoryDatabase()
        self.mock_upstream = mock_upstream
        self.policy = PolicyBody()
        self.mode = "NORMAL"
        self.paused = False
        self._event_cb: Callable[[dict], None] | None = None
        self._cache: dict[tuple[str, int], tuple[float, bytes]] = {}
        self._udp_transport: asyncio.DatagramTransport | None = None
        self._tcp_server: asyncio.AbstractServer | None = None
        self._loop: asyncio.AbstractEventLoop | None = None
        self.bound_port: int = listen_port

    def on_event(self, cb: Callable[[dict], None]) -> None:
        self._event_cb = cb

    def apply_policy(self, policy: PolicyBody) -> None:
        self.policy = policy
        self.flush()

    def set_mode(self, mode: str, paused: bool = False) -> None:
        self.mode = mode
        self.paused = paused
        self.flush()

    def flush(self) -> None:
        self._cache.clear()
        flush_windows_dns_cache()

    def _emit(self, payload: dict) -> None:
        if self._event_cb:
            try:
                self._event_cb(payload)
            except Exception:
                pass

    def _build_nxdomain(self, req: DNSRecord) -> bytes:
        reply = DNSRecord(DNSHeader(id=req.header.id, qr=1, aa=1, ra=1, rcode=RCODE.NXDOMAIN), q=req.q)
        return reply.pack()

    def _build_safesearch_reply(self, req: DNSRecord, qname: str, qtype: int, target: tuple[str, str, str]) -> bytes:
        cname_target, ipv4, ipv6 = target
        reply = req.reply()
        reply.add_answer(RR(qname, QTYPE.CNAME, rdata=CNAME(cname_target), ttl=60))
        if qtype == QTYPE.A and ipv4:
            reply.add_answer(RR(cname_target, QTYPE.A, rdata=A(ipv4), ttl=60))
        elif qtype == QTYPE.AAAA and ipv6:
            reply.add_answer(RR(cname_target, QTYPE.AAAA, rdata=AAAA(ipv6), ttl=60))
        return reply.pack()

    def _forward_upstream_sync(self, raw_req: bytes) -> bytes:
        if self.mock_upstream:
            return self.mock_upstream(DNSRecord.parse(raw_req))
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(2.5)
            sock.sendto(raw_req, (self.upstream_host, self.upstream_port))
            resp, _ = sock.recvfrom(4096)
            return resp

    def handle_dns_packet(self, raw_req: bytes) -> bytes:
        """Process a single DNS wire packet synchronously (reused by UDP, TCP, and unit tests)."""
        req = DNSRecord.parse(raw_req)
        qname = normalize_domain(str(req.q.qname))
        qtype = req.q.qtype

        # Firefox DoH canary domain MUST get NXDOMAIN when doh_guard_enabled
        if self.policy.doh_guard_enabled and qname == "use-application-dns.net":
            self._emit(
                {
                    "type": "blocked_domain",
                    "subject": "use-application-dns.net",
                    "fqdn": qname,
                    "rule_name": "DoH Canary Guard",
                    "reason": "Tắt DoH tự động của trình duyệt để dùng bộ lọc DNS gia đình.",
                    "actor": self.policy.updated_by_name,
                }
            )
            return self._build_nxdomain(req)

        decision: MatchDecision = evaluate_domain_policy(
            qname, self.policy, self.categories, mode=self.mode, paused=self.paused
        )

        if decision.action == "BLOCK":
            self._emit(
                {
                    "type": "blocked_domain",
                    "subject": decision.subject_etld1 or qname,
                    "fqdn": qname,
                    "rule_name": decision.rule_name,
                    "reason": decision.reason,
                    "actor": decision.actor,
                    "category": decision.category,
                }
            )
            return self._build_nxdomain(req)

        # SafeSearch enforcement (A, AAAA, CNAME)
        if self.policy.safesearch_enabled and qtype in {QTYPE.A, QTYPE.AAAA, QTYPE.CNAME}:
            ss = safesearch_override(qname)
            if ss:
                self._emit(
                    {
                        "type": "domain_query",
                        "subject": decision.subject_etld1 or qname,
                        "fqdn": qname,
                        "safesearch": True,
                    }
                )
                return self._build_safesearch_reply(req, str(req.q.qname), qtype, ss)

        # Cache lookup
        now = time.monotonic()
        cache_key = (qname, qtype)
        cached = self._cache.get(cache_key)
        if cached and cached[0] > now:
            resp_rec = DNSRecord.parse(cached[1])
            resp_rec.header.id = req.header.id
            self._emit({"type": "domain_query", "subject": decision.subject_etld1 or qname, "fqdn": qname})
            return resp_rec.pack()

        # Upstream forward + CNAME cloaking inspection
        raw_resp = self._forward_upstream_sync(raw_req)
        resp_rec = DNSRecord.parse(raw_resp)

        min_ttl = 60
        for rr in resp_rec.rr:
            if rr.ttl and rr.ttl < min_ttl:
                min_ttl = int(rr.ttl)
            if rr.rtype == QTYPE.CNAME:
                cname_target = normalize_domain(str(rr.rdata))
                cname_dec = evaluate_domain_policy(
                    cname_target, self.policy, self.categories, mode=self.mode, paused=self.paused
                )
                if cname_dec.action == "BLOCK":
                    self._emit(
                        {
                            "type": "blocked_domain",
                            "subject": registrable_domain(cname_target) or decision.subject_etld1,
                            "fqdn": qname,
                            "rule_name": f"CNAME cloaking -> {cname_dec.rule_name}",
                            "reason": cname_dec.reason,
                            "actor": cname_dec.actor,
                        }
                    )
                    return self._build_nxdomain(req)

        self._cache[cache_key] = (now + max(5, min(min_ttl, 300)), raw_resp)
        self._emit({"type": "domain_query", "subject": decision.subject_etld1 or qname, "fqdn": qname})
        return raw_resp

    async def start(self) -> int:
        self._loop = asyncio.get_running_loop()
        proxy = self

        class _UDPProto(asyncio.DatagramProtocol):
            def connection_made(self, transport):
                self.transport = transport

            def datagram_received(self, data, addr):
                try:
                    resp = proxy.handle_dns_packet(data)
                    self.transport.sendto(resp, addr)
                except Exception:
                    pass

        transport, _ = await self._loop.create_datagram_endpoint(
            _UDPProto, local_addr=(self.listen_host, self.listen_port)
        )
        self._udp_transport = transport
        sock = transport.get_extra_info("socket")
        if sock:
            self.bound_port = sock.getsockname()[1]

        async def _handle_tcp(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
            try:
                len_bytes = await reader.readexactly(2)
                (msg_len,) = struct.unpack("!H", len_bytes)
                data = await reader.readexactly(msg_len)
                resp = proxy.handle_dns_packet(data)
                writer.write(struct.pack("!H", len(resp)) + resp)
                await writer.drain()
            except Exception:
                pass
            finally:
                writer.close()

        self._tcp_server = await asyncio.start_server(_handle_tcp, self.listen_host, self.bound_port)
        return self.bound_port

    async def stop(self) -> None:
        if self._udp_transport:
            self._udp_transport.close()
            self._udp_transport = None
        if self._tcp_server:
            self._tcp_server.close()
            await self._tcp_server.wait_closed()
            self._tcp_server = None


class NetFilterController:
    """Facade matching Contract C5 used by TV2 Service Host."""

    def __init__(self, proxy: LocalDNSProxy | None = None) -> None:
        self.proxy = proxy or LocalDNSProxy()

    async def start(self) -> int:
        return await self.proxy.start()

    def apply_policy(self, policy: PolicyBody) -> None:
        self.proxy.apply_policy(policy)

    def set_mode(self, mode: str, paused: bool = False) -> None:
        self.proxy.set_mode(mode, paused=paused)

    def on_event(self, cb: Callable[[dict], None]) -> None:
        self.proxy.on_event(cb)

    def flush(self) -> None:
        self.proxy.flush()

    async def stop(self) -> None:
        await self.proxy.stop()
